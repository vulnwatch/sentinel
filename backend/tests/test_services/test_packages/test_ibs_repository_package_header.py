"""Tests for the ranged package header request
(`RepositoryHTTP.fetch_package_header()` in
backend/app/services/packages/ibs_repository_http.py).

Contract under test: docs/features/integrations/product-repository-downloads.md
(Anonymous requests; HTTP and Redirect Contract: `Accept-Encoding:
identity`, a declared content coding as a content-type failure before the
body is read, the one permitted 302 whose request repeats every request
header including `Range`, the package header media types; Resource and XML
Safety: `Content-Length` and the package header limit, checked before the
request; Package Header > Request and Response, each with its failure
category; Testing Requirements, the package header items) and
docs/features/packages/git-product-release-detection.md (Fetcher: Request
Delay: the spacing precedes every package header request and its
redirect).

The requests go through `httpx.MockTransport` to fictional URLs below
`TEST_BASE_URL`, scripted per URL with the live shapes of 2026-12-31
(a same-path 302 to `dist.suse.de`, then HTTP 206 as `application/x-rpm`,
or HTTP 206 directly as `application/x-download` with a `name`
parameter). The body bytes are opaque here; their validation is
`test_rpm_header.py`. No network, database, or Redis is used.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

import httpx
import pytest

from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import (
    PACKAGE_HEADER_MAX_BYTES,
    RepositoryDataError,
)
from app.services.packages.ibs_repository_http import (
    PACKAGE_HEADER_MEDIA_TYPES,
    RepositoryHTTP,
)
from tests.support.ibs_download import (
    REDIRECT_HOST,
    TEST_BASE_URL,
    DownloadServer,
    Responder,
    StreamedBody,
    streamed_response,
    unread_response,
)

pytestmark = pytest.mark.unit

_ROOT: Final = f"{TEST_BASE_URL}/SUSE/Products/FLES/16.0/x86_64/product"
_LOCATION: Final = "x86_64/example-1.0-160000.1.1.x86_64.rpm"
_PATH: Final = "/ibs/SUSE/Products/FLES/16.0/x86_64/product/" + _LOCATION
_SOURCE: Final = f"https://download.example.test{_PATH}"
_TARGET: Final = f"https://{REDIRECT_HOST}{_PATH}"
_END: Final = 1620
_TOTAL: Final = 927_340
_BODY: Final = bytes(range(256)) * 6 + bytes(_END - 1536)
_ACCEPT: Final = "application/x-rpm, application/x-download"


def _partial(
    body: bytes = _BODY,
    *,
    content_type: str | None = "application/x-rpm",
    content_range: list[str] | None = None,
    status: int = 206,
    extra: list[tuple[str, str]] | None = None,
) -> Responder:
    """A 206 response with the live headers; `Content-Length` is the
    length of `body` (`unread_response`)."""
    headers = [] if content_type is None else [("Content-Type", content_type)]
    ranges = (
        [f"bytes 0-{_END - 1}/{_TOTAL}"] if content_range is None else content_range
    )
    headers += [("Content-Range", value) for value in ranges]
    headers += extra or []
    return lambda _: unread_response(status, headers, body)


def _redirect(location: str = _TARGET, *, status: int = 302) -> Responder:
    """The live redirect: no body, served as `application/x-rpm`."""
    return lambda _: unread_response(
        status, [("Location", location), ("Content-Type", "application/x-rpm")], b""
    )


def _served(*responders: tuple[str, Responder]) -> DownloadServer:
    server = DownloadServer()
    for url, responder in responders:
        server.script(url, responder)
    return server


def _live_redirected() -> DownloadServer:
    return _served((_SOURCE, _redirect()), (_TARGET, _partial()))


def _live_direct(
    content_type: str = 'application/x-download;name="example.rpm"',
) -> DownloadServer:
    return _served((_SOURCE, _partial(content_type=content_type)))


class _Waiter:
    """A spacing state that records each wait and the requests sent so far."""

    def __init__(self, server: DownloadServer) -> None:
        self._server = server
        self.waits: list[int] = []

    async def wait(self) -> None:
        self.waits.append(len(self._server.requests))


async def _fetch(
    server: DownloadServer,
    *,
    end: int = _END,
    client: Callable[[httpx.MockTransport], httpx.AsyncClient] | None = None,
    waiter: _Waiter | None = None,
) -> bytes:
    transport = server.transport()
    async with (
        client(transport) if client else httpx.AsyncClient(transport=transport)
    ) as http:
        return await RepositoryHTTP(
            http, waiter or RequestSpacer()
        ).fetch_package_header(_ROOT, _LOCATION, end)


async def _failure(server: DownloadServer, **kwargs: object) -> RepositoryDataError:
    with pytest.raises(RepositoryDataError) as caught:
        await _fetch(server, **kwargs)  # type: ignore[arg-type]
    return caught.value


# --- Request ------------------------------------------------------------------------


class TestRequest:
    async def test_direct_206_returns_the_body(self) -> None:
        server = _live_direct()

        assert await _fetch(server) == _BODY
        (request,) = server.requests
        assert str(request.url) == _SOURCE
        assert request.method == "GET"
        assert request.headers["range"] == f"bytes=0-{_END - 1}"
        assert request.headers["accept-encoding"] == "identity"
        assert request.headers["accept"] == _ACCEPT

    async def test_redirect_repeats_the_range_and_every_request_header(self) -> None:
        server = _live_redirected()

        assert await _fetch(server) == _BODY
        first, second = server.requests
        assert (str(first.url), str(second.url)) == (_SOURCE, _TARGET)
        assert (
            second.headers["range"] == first.headers["range"] == (f"bytes=0-{_END - 1}")
        )
        assert dict(second.headers) == {**dict(first.headers), "host": REDIRECT_HOST}

    async def test_requests_carry_no_credential_cookie_or_client_default(
        self,
    ) -> None:
        """Anonymous requests: neither request of the redirect sends the
        client's `Authorization`, cookies, default headers, or query
        parameters; only its `User-Agent` is kept."""
        server = _live_redirected()

        def client(transport: httpx.MockTransport) -> httpx.AsyncClient:
            return httpx.AsyncClient(
                transport=transport,
                headers={
                    "Authorization": "Bearer fictional",
                    "X-Default": "1",
                    "User-Agent": "sentinel-test",
                },
                cookies={"session": "fictional"},
                params={"token": "fictional"},
                auth=("fictional-user", "fictional-password"),
            )

        assert await _fetch(server, client=client) == _BODY
        assert len(server.requests) == 2
        for request in server.requests:
            assert set(request.headers) == {
                "host",
                "accept",
                "accept-encoding",
                "range",
                "user-agent",
            }
            assert request.headers["user-agent"] == "sentinel-test"
            assert request.url.query == b""

    async def test_request_spacing_precedes_every_request_and_the_redirect(
        self,
    ) -> None:
        server = _live_redirected()
        waiter = _Waiter(server)

        await _fetch(server, waiter=waiter)

        # Each wait happened before the request it spaced.
        assert waiter.waits == [0, 1]

    async def test_range_end_at_the_limit_is_requested(self) -> None:
        """The limit itself is requested; the served body is then too
        short (a `size` failure), which keeps the test small."""
        end = PACKAGE_HEADER_MAX_BYTES
        body = StreamedBody([b"\x00" * 16])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[("Content-Range", f"bytes 0-{end - 1}/{end}")],
                ),
            )
        )

        assert (await _failure(server, end=end)).category == "size"
        assert server.requests[0].headers["range"] == f"bytes=0-{end - 1}"
        assert body.exhausted

    async def test_range_end_over_the_limit_fails_before_any_request(self) -> None:
        server = _live_direct()
        waiter = _Waiter(server)

        failure = await _failure(
            server, end=PACKAGE_HEADER_MAX_BYTES + 1, waiter=waiter
        )

        assert failure.category == "resource_limit"
        assert failure.http_status is None
        assert server.requests == []
        assert waiter.waits == []

    def test_limit_constant_matches_the_specification(self) -> None:
        assert PACKAGE_HEADER_MAX_BYTES == 64 * 1024 * 1024


# --- Status -------------------------------------------------------------------------


class TestStatus:
    @pytest.mark.parametrize("status", [200, 204, 404, 403, 416, 500, 503])
    async def test_status_other_than_206_fails_before_the_body_is_read(
        self, status: int
    ) -> None:
        body = StreamedBody([_BODY])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=status,
                    headers=[("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")],
                ),
            )
        )

        failure = await _failure(server)

        assert (failure.category, failure.http_status) == ("http_status", status)
        assert body.yielded == 0

    async def test_status_of_the_redirect_target_is_classified(self) -> None:
        server = _served(
            (_SOURCE, _redirect()), (_TARGET, _partial(status=200, content_range=[]))
        )

        failure = await _failure(server)

        assert (failure.category, failure.http_status) == ("http_status", 200)


# --- Representation ------------------------------------------------------------------


class TestRepresentation:
    @pytest.mark.parametrize(
        "content_type",
        [
            "application/x-rpm",
            "application/x-download",
            'application/x-download;name="example-1.0-160000.1.1.x86_64.rpm"',
            "application/x-rpm; charset=binary",
            "application/x-rpm;",
            "Application/X-RPM",
        ],
    )
    async def test_each_accepted_media_type(self, content_type: str) -> None:
        assert await _fetch(_live_direct(content_type)) == _BODY

    def test_accepted_media_types_match_the_specification(self) -> None:
        assert frozenset({"application/x-rpm", "application/x-download"}) == (
            PACKAGE_HEADER_MEDIA_TYPES
        )

    @pytest.mark.parametrize(
        "content_type",
        [
            pytest.param("application/octet-stream", id="octet-stream"),
            pytest.param("application/zstd", id="zstd"),
            pytest.param("application/x-gzip", id="gzip"),
            pytest.param("text/xml", id="xml"),
            pytest.param("application/x-rpm-extra", id="longer-subtype"),
            pytest.param("application/x-rpm; name", id="parameter-without-value"),
            pytest.param("", id="empty"),
            pytest.param(None, id="missing"),
        ],
    )
    async def test_other_media_type_fails_before_the_body_is_read(
        self, content_type: str | None
    ) -> None:
        body = StreamedBody([_BODY])
        headers = [("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")]
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body, content_type=content_type, status=206, headers=headers
                ),
            )
        )

        assert (await _failure(server)).category == "content_type"
        assert body.yielded == 0

    async def test_two_media_types_fail(self) -> None:
        server = _served(
            (
                _SOURCE,
                _partial(extra=[("Content-Type", "application/x-download")]),
            )
        )

        assert (await _failure(server)).category == "content_type"

    @pytest.mark.parametrize("coding", ["gzip", "zstd", "br", "identity, gzip"])
    async def test_declared_content_coding_fails_before_the_body_is_read(
        self, coding: str
    ) -> None:
        body = StreamedBody([_BODY])
        headers = [
            ("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}"),
            ("Content-Encoding", coding),
        ]
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body, content_type="application/x-rpm", status=206, headers=headers
                ),
            )
        )

        assert (await _failure(server)).category == "content_type"
        assert body.yielded == 0

    async def test_identity_content_coding_is_no_coding(self) -> None:
        server = _served((_SOURCE, _partial(extra=[("Content-Encoding", "identity")])))

        assert await _fetch(server) == _BODY


# --- Content-Range, Content-Length, and body length -----------------------------------


class TestSize:
    @pytest.mark.parametrize(
        "content_range",
        [
            pytest.param([], id="missing"),
            pytest.param(
                [f"bytes 0-{_END - 1}/{_TOTAL}"] * 2, id="duplicate-identical"
            ),
            pytest.param(
                [f"bytes 0-{_END - 1}/{_TOTAL}", f"bytes 0-{_END - 1}/{_TOTAL + 1}"],
                id="duplicate-different",
            ),
            pytest.param([f"bytes 0-{_END}/{_TOTAL}"], id="last-byte-beyond-end"),
            pytest.param([f"bytes 0-{_END - 2}/{_TOTAL}"], id="last-byte-before-end"),
            pytest.param([f"bytes 1-{_END - 1}/{_TOTAL}"], id="first-byte-not-zero"),
            pytest.param([f"bytes 0-{_END - 1}/*"], id="unknown-total"),
            pytest.param([f"bytes 0-{_END - 1}/{_END - 1}"], id="total-below-end"),
            pytest.param([f"bytes 00-{_END - 1}/{_TOTAL}"], id="leading-zero"),
            pytest.param([f"bytes 0-0{_END - 1}/{_TOTAL}"], id="leading-zero-last"),
            pytest.param([f"bytes 0-{_END - 1}/0{_TOTAL}"], id="leading-zero-total"),
            pytest.param([f"Bytes 0-{_END - 1}/{_TOTAL}"], id="unit-case"),
            pytest.param([f"bytes=0-{_END - 1}/{_TOTAL}"], id="request-syntax"),
            pytest.param([f"bytes  0-{_END - 1}/{_TOTAL}"], id="double-space"),
            pytest.param([f"bytes 0-{_END - 1}/{_TOTAL}, 0-1"], id="list"),
            pytest.param([f"bytes 0 - {_END - 1}/{_TOTAL}"], id="spaced-range"),
            pytest.param([f"bytes */{_TOTAL}"], id="unsatisfied"),
            pytest.param(["bytes 0-1619/+927340"], id="signed-total"),
            pytest.param([""], id="empty"),
        ],
    )
    async def test_missing_duplicate_or_different_content_range(
        self, content_range: list[str]
    ) -> None:
        server = _served((_SOURCE, _partial(content_range=content_range)))

        assert (await _failure(server)).category == "size"

    async def test_total_equal_to_the_end_is_accepted(self) -> None:
        server = _served(
            (_SOURCE, _partial(content_range=[f"bytes 0-{_END - 1}/{_END}"]))
        )

        assert await _fetch(server) == _BODY

    @pytest.mark.parametrize("length", [str(_END - 1), str(_END + 1), "0"])
    async def test_content_length_other_than_the_end(self, length: str) -> None:
        body = StreamedBody([_BODY])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[
                        ("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}"),
                        ("Content-Length", length),
                    ],
                ),
            )
        )

        assert (await _failure(server)).category == "size"
        assert body.yielded == 0

    @pytest.mark.parametrize(
        "lengths",
        [
            pytest.param([str(_END), str(_END)], id="duplicate"),
            pytest.param([f"+{_END}"], id="signed"),
            pytest.param([f"{_END}.0"], id="fraction"),
            pytest.param(["0x654"], id="hexadecimal"),
        ],
    )
    async def test_malformed_content_length(self, lengths: list[str]) -> None:
        body = StreamedBody([_BODY])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[
                        ("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}"),
                        *(("Content-Length", value) for value in lengths),
                    ],
                ),
            )
        )

        assert (await _failure(server)).category == "size"

    async def test_body_without_content_length_is_read_to_its_end(self) -> None:
        body = StreamedBody([_BODY[:100], _BODY[100:]])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")],
                ),
            )
        )

        assert await _fetch(server) == _BODY
        assert body.exhausted

    async def test_longer_body_stops_at_the_first_byte_beyond_the_end(self) -> None:
        body = StreamedBody([_BODY, b"\x00", b"never read"])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")],
                ),
            )
        )

        assert (await _failure(server)).category == "size"
        assert body.yielded == 2
        assert not body.exhausted

    async def test_shorter_body_is_size(self) -> None:
        body = StreamedBody([_BODY[:-1]])
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")],
                ),
            )
        )

        assert (await _failure(server)).category == "size"

    @pytest.mark.parametrize("delta", [-1, 1])
    async def test_body_length_disagreeing_with_its_content_length(
        self, delta: int
    ) -> None:
        """`Content-Length` equals the end, but the body is shorter or
        longer."""
        body = _BODY[:delta] if delta < 0 else _BODY + b"\x00"
        server = _served(
            (
                _SOURCE,
                lambda _: httpx.Response(
                    206,
                    headers=[
                        ("Content-Type", "application/x-rpm"),
                        ("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}"),
                        ("Content-Length", str(_END)),
                    ],
                    stream=httpx.ByteStream(body),
                ),
            )
        )

        assert (await _failure(server)).category == "size"

    async def test_interrupted_body_is_transport(self) -> None:
        body = StreamedBody([_BODY[:100]], error=httpx.ReadError("fictional"))
        server = _served(
            (
                _SOURCE,
                lambda _: streamed_response(
                    body,
                    content_type="application/x-rpm",
                    status=206,
                    headers=[("Content-Range", f"bytes 0-{_END - 1}/{_TOTAL}")],
                ),
            )
        )

        assert (await _failure(server)).category == "transport"


# --- Redirect ----------------------------------------------------------------------


class TestRedirect:
    @pytest.mark.parametrize("status", [301, 303, 307, 308])
    async def test_other_redirect_status_fails(self, status: int) -> None:
        server = _served((_SOURCE, _redirect(status=status)), (_TARGET, _partial()))

        failure = await _failure(server)

        assert (failure.category, failure.http_status) == ("redirect", status)
        assert len(server.requests) == 1

    @pytest.mark.parametrize(
        "location",
        [
            pytest.param(f"https://download.example.test{_PATH}", id="same-host"),
            pytest.param(f"https://mirror.example.test{_PATH}", id="other-host"),
            pytest.param(f"http://{REDIRECT_HOST}{_PATH}", id="downgrade"),
            pytest.param(f"https://{REDIRECT_HOST}:8443{_PATH}", id="port"),
            pytest.param(
                f"https://{REDIRECT_HOST}{_PATH.replace('/product/', '/update/')}",
                id="path-change",
            ),
            pytest.param(f"https://{REDIRECT_HOST}{_PATH}?x=1", id="query"),
            pytest.param(f"https://{REDIRECT_HOST}{_PATH}#x", id="fragment"),
            pytest.param(f"https://user@{REDIRECT_HOST}{_PATH}", id="user-info"),
            pytest.param(_PATH, id="relative"),
        ],
    )
    async def test_unsafe_redirect_target_fails(self, location: str) -> None:
        server = _served((_SOURCE, _redirect(location)), (_TARGET, _partial()))

        failure = await _failure(server)

        assert failure.category == "redirect"
        assert len(server.requests) == 1

    async def test_redirect_without_location_fails(self) -> None:
        server = _served(
            (
                _SOURCE,
                lambda _: unread_response(
                    302, [("Content-Type", "application/x-rpm")], b""
                ),
            )
        )

        assert (await _failure(server)).category == "redirect"

    async def test_second_redirect_fails(self) -> None:
        server = _served((_SOURCE, _redirect()), (_TARGET, _redirect()))

        failure = await _failure(server)

        assert (failure.category, failure.http_status) == ("redirect", 302)
        assert len(server.requests) == 2


# --- Transport ---------------------------------------------------------------------


class TestTransport:
    @pytest.mark.parametrize(
        ("error", "category"),
        [
            (httpx.ConnectError("fictional"), "transport"),
            (httpx.ReadTimeout("fictional"), "timeout"),
        ],
    )
    async def test_transport_failure_has_its_category(
        self, error: Exception, category: str
    ) -> None:
        def fail(_: httpx.Request) -> httpx.Response:
            raise error

        server = _served((_SOURCE, fail))

        assert (await _failure(server)).category == category
