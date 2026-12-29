"""Tests for the pool repository examinations of the Product GA evidence.

Contract under test: docs/features/packages/ibs-product-release-detection.md
(Product GA Evidence > Pool Repositories, Pool Examination, Pool Builds:
order and once-per-invocation reuse of complete and failed examinations;
Reuse and Cost; Reconciliation Boundary: no cross-invocation state; Fetcher:
Request Delay), docs/features/integrations/product-repository-downloads.md
(Download Origin: anonymous requests; HTTP and Redirect Contract; Repomd
Contract with Checksums; Resource and XML Safety with the primary limits;
Snapshot Consistency), the decisions
D6 (interning) and D7/D8 (failure reporting and order) of the tracking
issue, docs/features/platform/networking.md (HTTP Response Compression;
Redirect Policy, IBS Product-repodata exception), and
docs/features/integrations/ibs-integration.md (Product Repository Download
Boundary).

`ProductPoolExaminations` is driven through `httpx.MockTransport` with the
fictional pools of `tests/support/ibs_pool.py`; the parser matrices of
`ibs_repodata` and `ibs_primary` have their own tests. No network,
database, or Redis is used.
"""

from __future__ import annotations

import ast
import asyncio
import builtins
import gzip
import io
import os
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

import app.database
from app.services.packages import (
    ibs_primary,
    ibs_product_download,
    ibs_product_pool,
    ibs_repository_http,
)
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_product_pool import (
    PoolContents,
    PoolExamination,
    PoolFailure,
    ProductPoolExaminations,
    pool_order,
)
from app.services.packages.ibs_repodata import (
    PRIMARY_MAX_COMPRESSED_BYTES,
    PRIMARY_MAX_OPEN_BYTES,
    PRIMARY_MAX_RATIO,
    REPOMD_MAX_BYTES,
    RepositoryFailureCategory,
)
from tests.support.ibs_download import (
    REDIRECT_HOST,
    TEST_BASE_URL,
    Artifact,
    Responder,
    StreamedBody,
    gzip_member,
    gzip_response,
    redirect_response,
    streamed_response,
    unread_response,
    xml_response,
)
from tests.support.ibs_pool import (
    LIBVPX_SOURCE_RPM,
    ZSTD_PRIMARY_DATA,
    PoolServer,
    binary_entry,
    pool_artifact,
    pool_path,
    pool_repomd,
    primary_data,
    primary_document,
)

pytestmark = pytest.mark.unit

POOL: Final = "SUSE:Products:Example:1:x86_64"
OTHER_POOL: Final = "SUSE:Products:Example:2:x86_64"
DOWNLOAD_HOST: Final = "download.example.test"
DIST: Final = f"https://{REDIRECT_HOST}"
OTHER_RPM: Final = "example-1.0-150700.1.1.src.rpm"
DOCUMENT: Final = primary_document(
    binary_entry("libvpx7", LIBVPX_SOURCE_RPM),
    binary_entry("libvpx-devel", LIBVPX_SOURCE_RPM),
    binary_entry("example", OTHER_RPM, arch="noarch"),
)
CONTENTS: Final = PoolContents(source_rpms=frozenset({LIBVPX_SOURCE_RPM, OTHER_RPM}))
NOTHING: Final = PoolContents(source_rpms=frozenset())


def _item(document: bytes = DOCUMENT, **kwargs: Any) -> Artifact:
    return pool_artifact(document, **kwargs)


def _server(item: Artifact | None = None, pool: str = POOL) -> PoolServer:
    server = PoolServer()
    server.add(pool, item if item is not None else _item())
    return server


def _repomd(item: Artifact | None, **overrides: str) -> bytes:
    if item is None:
        return pool_repomd(ZSTD_PRIMARY_DATA)
    return pool_repomd(primary_data(item, overrides=overrides))


def _xml(document: bytes, content_type: str = "application/xml") -> Responder:
    return lambda _: xml_response(document, content_type=content_type)


def _status(status: int) -> Responder:
    return lambda _: unread_response(status, [("Content-Type", "text/html")], b"<x/>")


def _raise(error: BaseException) -> Responder:
    def respond(_: httpx.Request) -> httpx.Response:
        raise error

    return respond


def _stream(
    body: StreamedBody, content_type: str, headers: list[tuple[str, str]] | None = None
) -> Responder:
    return lambda _: streamed_response(body, content_type=content_type, headers=headers)


def _repomd_url(server: PoolServer, pool: str = POOL) -> str:
    return server.repomd_url(pool)


def _dist_url(server: PoolServer, item: Artifact, pool: str = POOL) -> str:
    return server.artifact_url(pool, item, host=REDIRECT_HOST)


def _serve_artifact(server: PoolServer, item: Artifact, pool: str = POOL) -> None:
    dist = _dist_url(server, item, pool)
    server.script(server.artifact_url(pool, item), lambda _: redirect_response(dist))
    server.script(dist, lambda _: gzip_response(item.compressed))


def _artifact_requests(server: PoolServer) -> list[httpx.Request]:
    return [r for r in server.requests if not r.url.path.endswith("repomd.xml")]


def _hosts(server: PoolServer) -> list[str]:
    return [request.url.host for request in server.requests]


async def _examine(
    server: PoolServer,
    *pools: str,
    client: httpx.AsyncClient | None = None,
    spacer: RequestSpacer | None = None,
) -> list[PoolExamination]:
    async with (
        client or server.client() as active,
        ProductPoolExaminations(
            active, spacer=spacer or RequestSpacer(), base_url=TEST_BASE_URL
        ) as examinations,
    ):
        return [await examinations.examine(pool) for pool in pools or (POOL,)]


async def _one(server: PoolServer, client: httpx.AsyncClient | None = None) -> Any:
    [result] = await _examine(server, client=client)
    return result


def _failed(
    result: PoolExamination,
    category: RepositoryFailureCategory,
    http_status: int | None = None,
) -> None:
    assert result == PoolFailure(category=category, http_status=http_status)


# ---------------------------------------------------------------------------
# Pool order (Pool Builds, step 1; D8)
# ---------------------------------------------------------------------------


class TestPoolOrder:
    def test_current_tier_then_historical_names_not_already_current(self) -> None:
        current = [
            "SUSE:Products:B:1:aarch64",
            "SUSE:Products:A:1:x86_64",
            "SUSE:Products:A:1",
        ]
        historical = [
            "SUSE:Products:A:1:x86_64",
            "SUSE:Products:C:1:s390x",
            "SUSE:Products:C:0:x86_64",
        ]

        assert pool_order(current, historical) == (
            "SUSE:Products:A:1",
            "SUSE:Products:A:1:x86_64",
            "SUSE:Products:B:1:aarch64",
            "SUSE:Products:C:0:x86_64",
            "SUSE:Products:C:1:s390x",
        )

    def test_unqualified_and_duplicate_names_are_dropped(self) -> None:
        names = [
            "SUSE:Updates:A:1:x86_64",
            "SUSE:Products:A:1:debug",
            "SUSE:Products:A:1:src",
            "SUSE:Products:MultiLinuxManagerTools:Ubuntu-24.04:x86_64",
            "SUSE:Products:A:..:x86_64",
            "SUSE:Products:A:1:x86_64",
            "SUSE:Products:A:1:x86_64",
        ]

        assert pool_order(names, names) == ("SUSE:Products:A:1:x86_64",)

    def test_without_pool_names_the_order_is_empty(self) -> None:
        assert pool_order([], []) == ()
        assert pool_order(["SUSE:Updates:A:1:x86_64"], []) == ()


# ---------------------------------------------------------------------------
# Accepted examinations and request shape
# ---------------------------------------------------------------------------


class TestExamination:
    async def test_live_shaped_pool_yields_its_source_rpms_with_exact_requests(
        self,
    ) -> None:
        item = _item()
        server = _server(item)

        assert await _one(server) == CONTENTS
        assert [str(request.url) for request in server.requests] == [
            f"https://{DOWNLOAD_HOST}{pool_path(POOL)}/repodata/repomd.xml",
            f"https://{DOWNLOAD_HOST}{pool_path(POOL)}/{item.href}",
            f"{DIST}{pool_path(POOL)}/{item.href}",
            f"https://{DOWNLOAD_HOST}{pool_path(POOL)}/repodata/repomd.xml",
        ]
        assert pool_path(POOL) == "/ibs/SUSE/Products/Example/1/x86_64/product"

    async def test_artifact_served_directly_is_accepted(self) -> None:
        server = PoolServer()
        server.add(POOL, _item(), direct=True)

        assert await _one(server) == CONTENTS
        assert REDIRECT_HOST not in _hosts(server)

    @pytest.mark.parametrize("checksum_type", ["sha512", "sha256", "sha"])
    async def test_every_checksum_algorithm_is_accepted(
        self, checksum_type: str
    ) -> None:
        assert await _one(_server(_item(checksum_type=checksum_type))) == CONTENTS

    async def test_repomd_404_is_a_pool_that_ships_nothing(self) -> None:
        server = PoolServer()

        assert await _one(server) == NOTHING
        assert len(server.requests) == 1

    async def test_zstd_primary_ships_nothing_without_artifact_request(self) -> None:
        server = PoolServer()
        server.add(POOL, None)

        assert await _one(server) == NOTHING
        assert len(server.requests) == 1

    async def test_non_gzip_entry_with_invalid_other_fields_ships_nothing(self) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _repomd_url(server),
            _xml(
                _repomd(
                    item,
                    location='<location href="repodata/primary.xml.zst"/>',
                    checksum=f'<checksum type="md5">{"0" * 7}</checksum>',
                    size="<size>-1</size><size>2</size>",
                )
            ),
        )

        assert await _one(server) == NOTHING
        assert len(server.requests) == 1

    async def test_unsafe_non_gzip_location_fails_without_artifact_request(
        self,
    ) -> None:
        item = _item()
        server = _server(item)
        location = '<location href="repodata/../primary.xml.zst"/>'
        server.script(_repomd_url(server), _xml(_repomd(item, location=location)))

        _failed(await _one(server), "unsafe_path")
        assert len(server.requests) == 1

    @pytest.mark.parametrize(
        "document",
        [
            pytest.param(pool_repomd(), id="no-primary"),
            pytest.param(
                pool_repomd(primary_data(_item()), ZSTD_PRIMARY_DATA), id="two-primary"
            ),
        ],
    )
    async def test_repomd_without_exactly_one_primary_fails(
        self, document: bytes
    ) -> None:
        server = _server()
        server.script(_repomd_url(server), _xml(document))

        _failed(await _one(server), "xml_structure")
        assert len(server.requests) == 1

    async def test_every_request_is_anonymous_identity_get_despite_client_defaults(
        self,
    ) -> None:
        item = _item()
        server = _server(item)
        server.script(
            server.artifact_url(POOL, item),
            lambda _: httpx.Response(
                302,
                headers={
                    "Location": _dist_url(server, item),
                    "Set-Cookie": "planted=fictional-planted; Path=/",
                },
            ),
        )
        client = httpx.AsyncClient(
            transport=server.transport(),
            headers={
                "Authorization": "Bearer fictional-token",
                "X-Api-Key": "fictional-key",
                "User-Agent": "Sentinel/test (fictional)",
            },
            params={"apikey": "fictional-param"},
            auth=("fictional-user", "fictional-pass"),
            cookies={"session": "fictional"},
            follow_redirects=True,
        )

        assert await _one(server, client) == CONTENTS
        assert len(server.requests) == 4
        for request in server.requests:
            assert request.method == "GET"
            assert request.url.query == b""
            assert set(request.headers) == {
                "host",
                "accept",
                "accept-encoding",
                "user-agent",
            }
            assert request.headers["accept-encoding"] == "identity"
            assert request.headers["user-agent"] == "Sentinel/test (fictional)"
        assert "application/xml" in server.requests[0].headers["accept"]
        assert "gzip" in server.requests[1].headers["accept"]
        assert "gzip" in server.requests[2].headers["accept"]


# ---------------------------------------------------------------------------
# Redirects
# ---------------------------------------------------------------------------

_NON_COMPLIANT: Final[dict[str, Callable[[str], str]]] = {
    "other-host": lambda p: f"https://dist.example.test{p}",
    "same-origin": lambda p: f"https://{DOWNLOAD_HOST}{p}",
    "http-downgrade": lambda p: f"http://{REDIRECT_HOST}{p}",
    "explicit-port": lambda p: f"https://{REDIRECT_HOST}:443{p}",
    "userinfo": lambda p: f"https://fictional-user@{REDIRECT_HOST}{p}",
    "query": lambda p: f"{DIST}{p}?mirror=1",
    "fragment": lambda p: f"{DIST}{p}#f",
    "path-change": lambda p: f"{DIST}{p.replace('/product/', '/update/')}",
    "dot-segment": lambda p: f"{DIST}{p.replace('/ibs/', '/ibs/./')}",
    "relative": lambda p: p,
    "empty": lambda p: "",
}


class TestRedirect:
    async def test_302_for_repomd_fails_without_following(self) -> None:
        item = _item()
        server = _server(item)
        target = server.repomd_url(POOL, host=REDIRECT_HOST)
        server.script(_repomd_url(server), lambda _: redirect_response(target))
        server.script(target, _xml(_repomd(item)))

        _failed(await _one(server), "redirect", 302)
        assert server.requests_to(target) == []

    @pytest.mark.parametrize("kind", list(_NON_COMPLIANT))
    async def test_non_compliant_artifact_302_fails_without_following(
        self, kind: str
    ) -> None:
        item = _item()
        server = _server(item)
        location = _NON_COMPLIANT[kind](f"{pool_path(POOL)}/{item.href}")
        server.script(
            server.artifact_url(POOL, item), lambda _: redirect_response(location)
        )

        _failed(await _one(server), "redirect", 302)
        assert _hosts(server) == [DOWNLOAD_HOST, DOWNLOAD_HOST]

    @pytest.mark.parametrize("status", [301, 303, 307, 308])
    async def test_other_3xx_with_compliant_location_fails(self, status: int) -> None:
        item = _item()
        server = _server(item)
        server.script(
            server.artifact_url(POOL, item),
            lambda _: redirect_response(_dist_url(server, item), status=status),
        )

        _failed(await _one(server), "redirect", status)
        assert REDIRECT_HOST not in _hosts(server)

    async def test_second_redirect_from_dist_fails(self) -> None:
        item = _item()
        server = _server(item)
        dist = _dist_url(server, item)
        server.script(dist, lambda _: redirect_response(dist))

        _failed(await _one(server), "redirect", 302)
        assert len(server.requests_to(dist)) == 1


# ---------------------------------------------------------------------------
# Status, transport, media type, content coding
# ---------------------------------------------------------------------------


class TestResponses:
    @pytest.mark.parametrize("status", [403, 410, 500, 503])
    async def test_repomd_non_success_status_fails(self, status: int) -> None:
        server = _server()
        server.script(_repomd_url(server), _status(status))

        _failed(await _one(server), "http_status", status)
        assert len(server.requests) == 1

    @pytest.mark.parametrize("status", [403, 404, 500])
    async def test_artifact_non_success_status_fails(self, status: int) -> None:
        item = _item()
        server = _server(item)
        server.script(_dist_url(server, item), _status(status))

        _failed(await _one(server), "http_status", status)

    @pytest.mark.parametrize(
        ("error", "category"),
        [
            pytest.param(httpx.ConnectError("x"), "transport", id="connect"),
            pytest.param(httpx.ReadTimeout("x"), "timeout", id="timeout"),
        ],
    )
    @pytest.mark.parametrize("resource", ["repomd", "artifact"])
    async def test_failure_at_send_is_classified(
        self, error: Exception, category: RepositoryFailureCategory, resource: str
    ) -> None:
        item = _item()
        server = _server(item)
        url = _repomd_url(server) if resource == "repomd" else _dist_url(server, item)
        server.script(url, _raise(error))

        _failed(await _one(server), category)

    async def test_interrupted_artifact_body_is_transport(self) -> None:
        item = _item()
        server = _server(item)
        body = StreamedBody([item.compressed[:20]], error=httpx.ReadError("reset"))
        server.script(_dist_url(server, item), _stream(body, "application/x-gzip"))

        _failed(await _one(server), "transport")
        assert body.exhausted

    @pytest.mark.parametrize("coding", ["gzip", "br", "zstd", "gzip, gzip"])
    @pytest.mark.parametrize("resource", ["repomd", "artifact"])
    async def test_declared_content_coding_fails_before_reading(
        self, resource: str, coding: str
    ) -> None:
        item = _item()
        server = _server(item)
        headers = [("Content-Encoding", coding)]
        if resource == "repomd":
            body = StreamedBody([_repomd(item)])
            server.script(
                _repomd_url(server), _stream(body, "application/xml", headers)
            )
        else:
            body = StreamedBody([item.compressed])
            server.script(
                _dist_url(server, item), _stream(body, "application/x-gzip", headers)
            )

        _failed(await _one(server), "content_type")
        assert body.yielded == 0

    @pytest.mark.parametrize(
        "content_type",
        [
            "application/gzip",
            "application/x-gzip",
            'application/x-gzip;name="x-primary.xml.gz"',
        ],
    )
    async def test_accepted_artifact_media_type(self, content_type: str) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _dist_url(server, item),
            lambda _: gzip_response(item.compressed, content_type=content_type),
        )

        assert await _one(server) == CONTENTS

    @pytest.mark.parametrize(
        "headers",
        [
            pytest.param([("Content-Type", "application/xml")], id="xml"),
            pytest.param([("Content-Type", "application/zstd")], id="zstd"),
            pytest.param([("Content-Type", "application/octet-stream")], id="octet"),
            pytest.param([], id="missing"),
            pytest.param([("Content-Type", "application/gzip")] * 2, id="duplicated"),
        ],
    )
    async def test_rejected_artifact_media_type(
        self, headers: list[tuple[str, str]]
    ) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _dist_url(server, item),
            lambda _: unread_response(200, headers, item.compressed),
        )

        _failed(await _one(server), "content_type")

    @pytest.mark.parametrize(
        "content_type", ["text/html", "application/gzip", "application/json"]
    )
    async def test_rejected_repomd_media_type(self, content_type: str) -> None:
        server = _server()
        server.script(_repomd_url(server), _xml(_repomd(_item()), content_type))

        _failed(await _one(server), "content_type")
        assert len(server.requests) == 1

    @pytest.mark.parametrize(
        "compressed",
        [
            pytest.param(DOCUMENT, id="plain-xml"),
            pytest.param(b"\x28\xb5\x2f\xfd" + DOCUMENT, id="zstd-magic"),
        ],
    )
    async def test_artifact_without_gzip_magic_fails(self, compressed: bytes) -> None:
        item = Artifact(
            compressed=compressed,
            open_bytes=DOCUMENT,
            location="repodata/primary.xml.gz",
        )

        _failed(await _one(_server(item)), "content_type")


# ---------------------------------------------------------------------------
# Sizes, gzip, and checksums
# ---------------------------------------------------------------------------

_MALFORMED_LENGTHS: Final = [
    pytest.param(["{n}", "{n}"], id="duplicate"),
    pytest.param(["+{n}"], id="signed"),
    pytest.param(["0x{n}"], id="hexadecimal"),
    pytest.param([""], id="empty"),
]


class TestSizes:
    async def test_repomd_content_length_over_limit_fails_before_reading(
        self,
    ) -> None:
        server = _server()
        body = StreamedBody([b"x"])
        headers = [("Content-Length", str(REPOMD_MAX_BYTES + 1))]
        server.script(_repomd_url(server), _stream(body, "application/xml", headers))

        _failed(await _one(server), "resource_limit")
        assert body.yielded == 0

    async def test_artifact_content_length_over_limit_fails_before_reading(
        self,
    ) -> None:
        item = _item()
        server = _server(item)
        body = StreamedBody([item.compressed])
        headers = [("Content-Length", str(PRIMARY_MAX_COMPRESSED_BYTES + 1))]
        server.script(
            _dist_url(server, item), _stream(body, "application/x-gzip", headers)
        )

        _failed(await _one(server), "resource_limit")
        assert body.yielded == 0

    @pytest.mark.parametrize("delta", [-1, 1])
    async def test_artifact_content_length_differing_from_repomd_size_fails(
        self, delta: int
    ) -> None:
        item = _item()
        server = _server(item)
        body = StreamedBody([item.compressed])
        headers = [("Content-Length", str(len(item.compressed) + delta))]
        server.script(
            _dist_url(server, item), _stream(body, "application/x-gzip", headers)
        )

        _failed(await _one(server), "size")
        assert body.yielded == 0

    @pytest.mark.parametrize("values", _MALFORMED_LENGTHS)
    async def test_malformed_artifact_content_length_fails(
        self, values: list[str]
    ) -> None:
        item = _item()
        server = _server(item)
        size = str(len(item.compressed))
        headers = [("Content-Length", v.replace("{n}", size)) for v in values]
        server.script(
            _dist_url(server, item),
            _stream(StreamedBody([item.compressed]), "application/x-gzip", headers),
        )

        _failed(await _one(server), "size")

    async def test_bytes_beyond_declared_size_abort_without_content_length(
        self,
    ) -> None:
        item = _item()
        server = _server(item)
        body = StreamedBody([item.compressed, *(b"\x00" * 1024 for _ in range(64))])
        server.script(_dist_url(server, item), _stream(body, "application/x-gzip"))

        _failed(await _one(server), "size")
        assert not body.exhausted

    @pytest.mark.parametrize(
        ("size", "open_size", "category"),
        [
            pytest.param(0, 0, "size", id="zero-byte"),
            pytest.param(
                PRIMARY_MAX_COMPRESSED_BYTES + 1,
                1,
                "resource_limit",
                id="compressed-over-limit",
            ),
            pytest.param(
                PRIMARY_MAX_COMPRESSED_BYTES,
                PRIMARY_MAX_OPEN_BYTES + 1,
                "resource_limit",
                id="open-over-limit",
            ),
            pytest.param(
                1000,
                1000 * PRIMARY_MAX_RATIO + 1,
                "resource_limit",
                id="ratio-over-limit",
            ),
        ],
    )
    async def test_declared_size_outside_limits_fails_without_artifact_request(
        self, size: int, open_size: int, category: RepositoryFailureCategory
    ) -> None:
        item = _item()
        server = _server(item)
        overrides = {
            "size": f"<size>{size}</size>",
            "open-size": f"<open-size>{open_size}</open-size>",
        }
        server.script(_repomd_url(server), _xml(_repomd(item, **overrides)))

        _failed(await _one(server), category)
        assert _artifact_requests(server) == []

    async def test_decompressed_bytes_over_open_size_abort_while_streaming(
        self,
    ) -> None:
        document = DOCUMENT.replace(b"</metadata>", b" " * 200_000 + b"</metadata>")
        item = Artifact(
            compressed=gzip.compress(document, compresslevel=0, mtime=0),
            open_bytes=document,
            location="repodata/primary.xml.gz",
        )
        server = _server(item)
        server.script(
            _repomd_url(server),
            _xml(_repomd(item, **{"open-size": "<open-size>2000</open-size>"})),
        )
        chunks = [item.compressed[i : i + 1024] for i in range(0, 300_000, 1024)]
        body = StreamedBody(chunk for chunk in chunks if chunk)
        server.script(_dist_url(server, item), _stream(body, "application/x-gzip"))

        _failed(await _one(server), "size")
        assert body.yielded < 10
        assert not body.exhausted

    async def test_decompressed_bytes_short_of_open_size_fails(self) -> None:
        item = _item()
        server = _server(item)
        open_size = f"<open-size>{len(item.open_bytes) + 1}</open-size>"
        server.script(
            _repomd_url(server), _xml(_repomd(item, **{"open-size": open_size}))
        )

        _failed(await _one(server), "size")


def _flip(data: bytes, index: int) -> bytes:
    mutable = bytearray(data)
    mutable[index] ^= 0xFF
    return bytes(mutable)


_MEMBER: Final = gzip_member(DOCUMENT)


class TestGzipAndChecksums:
    @pytest.mark.parametrize(
        "compressed",
        [
            pytest.param(_MEMBER[:-4], id="truncated-trailer"),
            pytest.param(_MEMBER[:30], id="truncated-stream"),
            pytest.param(_MEMBER + _MEMBER, id="concatenated-members"),
            pytest.param(_MEMBER + b"\x00" * 8, id="zero-padding"),
            pytest.param(_MEMBER + b"junk", id="trailing-bytes"),
            pytest.param(_flip(_MEMBER, -8), id="crc"),
            pytest.param(_flip(_MEMBER, -1), id="isize"),
        ],
    )
    async def test_invalid_gzip_member_fails(self, compressed: bytes) -> None:
        item = Artifact(
            compressed=compressed,
            open_bytes=DOCUMENT,
            location="repodata/primary.xml.gz",
        )

        _failed(await _one(_server(item)), "gzip")

    @pytest.mark.parametrize("checksum_type", ["sha512", "sha256", "sha"])
    @pytest.mark.parametrize("field", ["checksum", "open-checksum"])
    async def test_checksum_mismatch_fails(
        self, checksum_type: str, field: str
    ) -> None:
        item = _item(checksum_type=checksum_type)
        length = {"sha512": 128, "sha256": 64, "sha": 40}[checksum_type]
        server = _server(item)
        markup = f'<{field} type="{checksum_type}">{"0" * length}</{field}>'
        server.script(_repomd_url(server), _xml(_repomd(item, **{field: markup})))

        _failed(await _one(server), "checksum")

    async def test_unsupported_checksum_fails_without_artifact_request(
        self,
    ) -> None:
        item = _item()
        server = _server(item)
        markup = f'<checksum type="sha384">{"0" * 96}</checksum>'
        server.script(_repomd_url(server), _xml(_repomd(item, checksum=markup)))

        _failed(await _one(server), "checksum")
        assert len(server.requests) == 1


# ---------------------------------------------------------------------------
# Document failures through the boundary
# ---------------------------------------------------------------------------


class TestDocument:
    @pytest.mark.parametrize(
        ("document", "category"),
        [
            pytest.param(
                DOCUMENT.replace(
                    b"<metadata", b'<!DOCTYPE metadata [<!ENTITY e "x">]><metadata', 1
                ),
                "xml_structure",
                id="entity-declaration",
            ),
            pytest.param(
                primary_document(binary_entry("a", "a.rpm")),
                "xml_structure",
                id="malformed-sourcerpm",
            ),
            pytest.param(
                primary_document(binary_entry("a", "")), "xml_structure", id="empty"
            ),
            pytest.param(
                DOCUMENT.replace(b"</metadata>\n", b""), "xml_structure", id="truncated"
            ),
            pytest.param(
                primary_document(namespace="http://linux.duke.edu/metadata/repo"),
                "xml_structure",
                id="other-namespace",
            ),
            pytest.param(
                DOCUMENT.replace(
                    b"</metadata>",
                    b"<x>" * ibs_primary.PRIMARY_MAX_DEPTH
                    + b"</x>" * ibs_primary.PRIMARY_MAX_DEPTH
                    + b"</metadata>",
                ),
                "resource_limit",
                id="depth",
            ),
        ],
    )
    async def test_invalid_document_fails_the_pool(
        self, document: bytes, category: RepositoryFailureCategory
    ) -> None:
        _failed(await _one(_server(_item(document))), category)

    async def test_source_entries_and_empty_document_complete(self) -> None:
        document = primary_document(
            '<package type="rpm"><arch>src</arch></package>',
            '<package type="rpm"><arch>nosrc</arch></package>',
        )

        assert await _one(_server(_item(document))) == NOTHING


# ---------------------------------------------------------------------------
# Snapshot consistency
# ---------------------------------------------------------------------------


def _later(item: Artifact, *, document: bytes | None = None) -> Artifact:
    return pool_artifact(
        document if document is not None else item.open_bytes,
        checksum_type=item.checksum_type,
        timestamp=item.timestamp + 1,
        location=item.location,
    )


class TestSnapshotConsistency:
    async def test_equal_snapshots_download_the_artifact_once(self) -> None:
        item = _item()
        server = _server(item)

        assert await _one(server) == CONTENTS
        assert len(server.requests_to(_repomd_url(server))) == 2
        assert len(server.requests_to(_dist_url(server, item))) == 1

    async def test_unrelated_repodata_change_does_not_restart(self) -> None:
        item = _item()
        server = _server(item)
        first = _repomd(item)
        second = first.replace(b"<revision>1746790405<", b"<revision>1<").replace(
            b"e" * 64, b"0" * 64
        )
        assert first != second
        server.script(_repomd_url(server), _xml(first), _xml(second))

        assert await _one(server) == CONTENTS
        assert _hosts(server).count(REDIRECT_HOST) == 1

    async def test_changed_snapshot_restarts_once_with_the_second_snapshot(
        self,
    ) -> None:
        old = _item(primary_document(binary_entry("old", "old-1-1.src.rpm")))
        new = _item()
        server = _server(old)
        _serve_artifact(server, new)
        server.script(_repomd_url(server), _xml(_repomd(old)), _xml(_repomd(new)))

        assert await _one(server) == CONTENTS
        assert len(server.requests_to(_repomd_url(server))) == 3
        assert len(server.requests_to(_dist_url(server, old))) == 1
        assert len(server.requests_to(_dist_url(server, new))) == 1

    async def test_repeated_change_is_snapshot_changed(self) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _repomd_url(server),
            _xml(_repomd(item)),
            _xml(_repomd(_later(item))),
            _xml(_repomd(_later(_later(item)))),
        )

        _failed(await _one(server), "snapshot_changed")
        assert len(server.requests_to(_repomd_url(server))) == 3
        assert _hosts(server).count(REDIRECT_HOST) == 2

    @pytest.mark.parametrize("second", ["absent", "zstd"])
    async def test_second_snapshot_without_gzip_primary_ships_nothing(
        self, second: str
    ) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _repomd_url(server),
            _xml(_repomd(item)),
            _status(404) if second == "absent" else _xml(_repomd(None)),
        )

        assert await _one(server) == NOTHING
        assert len(server.requests_to(_repomd_url(server))) == 2
        assert _hosts(server).count(REDIRECT_HOST) == 1

    async def test_second_snapshot_without_primary_fails(self) -> None:
        item = _item()
        server = _server(item)
        server.script(_repomd_url(server), _xml(_repomd(item)), _xml(pool_repomd()))

        _failed(await _one(server), "xml_structure")

    @pytest.mark.parametrize("third", ["absent", "zstd"])
    async def test_disappearance_after_restart_is_snapshot_changed(
        self, third: str
    ) -> None:
        item = _item()
        server = _server(item)
        server.script(
            _repomd_url(server),
            _xml(_repomd(item)),
            _xml(_repomd(_later(item))),
            _status(404) if third == "absent" else _xml(_repomd(None)),
        )

        _failed(await _one(server), "snapshot_changed")
        assert _hosts(server).count(REDIRECT_HOST) == 2

    async def test_second_snapshot_failure_fails(self) -> None:
        item = _item()
        server = _server(item)
        server.script(_repomd_url(server), _xml(_repomd(item)), _status(503))

        _failed(await _one(server), "http_status", 503)


# ---------------------------------------------------------------------------
# Once per invocation, failure reporting, interning
# ---------------------------------------------------------------------------


class TestReuse:
    async def test_each_pool_is_examined_once_and_reused(self) -> None:
        server = _server()

        results = await _examine(server, POOL, POOL, POOL)

        assert results == [CONTENTS] * 3
        assert results[0] is results[1] is results[2]
        assert len(server.requests) == 4

    async def test_a_failed_pool_is_reused_without_another_request(self) -> None:
        server = _server()
        server.script(_repomd_url(server), _status(503), _xml(_repomd(_item())))

        results = await _examine(server, POOL, POOL)

        assert results == [PoolFailure(category="http_status", http_status=503)] * 2
        assert len(server.requests) == 1

    async def test_concurrent_examinations_of_one_pool_share_one(self) -> None:
        server = _server()

        async with (
            server.client() as client,
            ProductPoolExaminations(
                client, spacer=RequestSpacer(), base_url=TEST_BASE_URL
            ) as examinations,
        ):
            results = await asyncio.gather(
                *(examinations.examine(POOL) for _ in range(5))
            )

        assert results == [CONTENTS] * 5
        assert len(server.requests) == 4

    async def test_new_failures_are_drained_once_in_examination_order(self) -> None:
        third = "SUSE:Products:Example:3:x86_64"
        server = _server()
        server.add(OTHER_POOL, _item())
        server.add(third, _item())
        server.script(_repomd_url(server, OTHER_POOL), _status(403))
        server.script(_repomd_url(server, third), _raise(httpx.ConnectError("x")))

        async with (
            server.client() as client,
            ProductPoolExaminations(
                client, spacer=RequestSpacer(), base_url=TEST_BASE_URL
            ) as examinations,
        ):
            assert examinations.drain_new_failures() == []
            await examinations.examine(third)
            await examinations.examine(POOL)
            await examinations.examine(OTHER_POOL)
            first = examinations.drain_new_failures()
            await examinations.examine(OTHER_POOL)
            await examinations.examine(third)
            second = examinations.drain_new_failures()

        assert first == [
            (third, PoolFailure(category="transport")),
            (OTHER_POOL, PoolFailure(category="http_status", http_status=403)),
        ]
        assert second == []

    async def test_complete_pools_are_never_reported_as_failures(self) -> None:
        server = _server()
        server.add(OTHER_POOL, None)

        async with (
            server.client() as client,
            ProductPoolExaminations(
                client, spacer=RequestSpacer(), base_url=TEST_BASE_URL
            ) as examinations,
        ):
            await examinations.examine(POOL)
            await examinations.examine(OTHER_POOL)
            await examinations.examine("SUSE:Products:Example:9:x86_64")

            assert examinations.drain_new_failures() == []

    async def test_a_new_invocation_examines_again(self) -> None:
        server = _server()
        server.script(_repomd_url(server), _status(503), _xml(_repomd(_item())))

        first = await _examine(server)
        second = await _examine(server)

        assert first == [PoolFailure(category="http_status", http_status=503)]
        assert second == [CONTENTS]

    async def test_exit_clears_the_cached_results(self) -> None:
        server = _server()

        async with server.client() as client:
            examinations = ProductPoolExaminations(
                client, spacer=RequestSpacer(), base_url=TEST_BASE_URL
            )
            async with examinations:
                await examinations.examine(POOL)
            async with examinations:
                await examinations.examine(POOL)

        assert len(server.requests) == 8

    @pytest.mark.parametrize(
        "name",
        [
            "SUSE:Updates:Example:1:x86_64",
            "SUSE:Products:Example:1:debug",
            "SUSE:Products:Debian:12",
            "SUSE:Products:..:x86_64",
            "",
        ],
    )
    async def test_unqualified_name_raises_without_request(self, name: str) -> None:
        server = _server()

        with pytest.raises(ValueError, match="qualified pool"):
            await _examine(server, name)

        assert server.requests == []

    async def test_pools_sharing_a_build_share_its_string(self) -> None:
        server = _server()
        # Built separately so that the parsers see distinct byte sequences.
        server.add(OTHER_POOL, _item(DOCUMENT.replace(b"<summary>", b"<summary>x")))

        first, second = await _examine(server, POOL, OTHER_POOL)

        assert isinstance(first, PoolContents)
        assert isinstance(second, PoolContents)
        assert first == second
        (one,) = (name for name in first.source_rpms if name == LIBVPX_SOURCE_RPM)
        (two,) = (name for name in second.source_rpms if name == LIBVPX_SOURCE_RPM)
        assert one is two


# ---------------------------------------------------------------------------
# Request delay (Fetcher: Request Delay)
# ---------------------------------------------------------------------------


def _recorded_waits(
    monkeypatch: pytest.MonkeyPatch, server: PoolServer
) -> list[tuple[float, int]]:
    """Record each delay and the number of requests served before it."""
    waits: list[tuple[float, int]] = []

    async def sleep(delay: float) -> None:
        waits.append((delay, len(server.requests)))

    monkeypatch.setattr(
        ibs_product_download,
        "asyncio",
        SimpleNamespace(Lock=asyncio.Lock, sleep=sleep),
    )
    return waits


class TestRequestDelay:
    async def test_every_request_waits_on_the_shared_spacer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two pools: R1, artifact, redirect, R2 each, and a 404 pool; every
        request after the first of the invocation waits once."""
        server = _server()
        server.add(OTHER_POOL, _item())
        waits = _recorded_waits(monkeypatch, server)

        results = await _examine(
            server,
            POOL,
            OTHER_POOL,
            "SUSE:Products:Absent:1:x86_64",
            spacer=RequestSpacer(0.25),
        )

        assert results == [CONTENTS, CONTENTS, NOTHING]
        assert len(server.requests) == 9
        assert waits == [(0.25, count) for count in range(1, 9)]

    async def test_restart_requests_are_delayed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        old = _item(primary_document(binary_entry("old", "old-1-1.src.rpm")))
        new = _item()
        server = _server(old)
        _serve_artifact(server, new)
        server.script(_repomd_url(server), _xml(_repomd(old)), _xml(_repomd(new)))
        waits = _recorded_waits(monkeypatch, server)

        assert await _examine(server, spacer=RequestSpacer(0.5)) == [CONTENTS]
        # R1, artifact, redirect, R2 (changed), artifact, redirect, R3.
        assert len(server.requests) == 7
        assert waits == [(0.5, count) for count in range(1, 7)]

    async def test_spacer_used_before_delays_the_first_pool_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _server()
        waits = _recorded_waits(monkeypatch, server)
        spacer = RequestSpacer(1.0)
        await spacer.wait()  # An earlier request of the same invocation.

        await _examine(server, spacer=spacer)

        assert waits == [(1.0, count) for count in range(4)]

    async def test_zero_delay_never_waits(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _server()
        waits = _recorded_waits(monkeypatch, server)

        assert await _examine(server) == [CONTENTS]
        assert waits == []


# ---------------------------------------------------------------------------
# Propagation and persistence-free boundary
# ---------------------------------------------------------------------------


class TestPropagation:
    @pytest.mark.parametrize(
        "error", [asyncio.CancelledError, MemoryError], ids=lambda e: e.__name__
    )
    @pytest.mark.parametrize("stage", ["send", "body"])
    async def test_error_raised_by_transport_propagates_without_caching(
        self, error: type[BaseException], stage: str
    ) -> None:
        item = _item()
        server = _server(item)
        url = _dist_url(server, item)
        if stage == "send":
            server.script(
                url, _raise(error()), lambda _: gzip_response(item.compressed)
            )
        else:
            body = StreamedBody([item.compressed[:5]], error=error())
            server.script(
                url,
                _stream(body, "application/x-gzip"),
                lambda _: gzip_response(item.compressed),
            )

        async with (
            server.client() as client,
            ProductPoolExaminations(
                client, spacer=RequestSpacer(), base_url=TEST_BASE_URL
            ) as examinations,
        ):
            with pytest.raises(error):
                await examinations.examine(POOL)
            assert examinations.drain_new_failures() == []
            assert await examinations.examine(POOL) == CONTENTS

    async def test_examination_opens_no_database_session_and_no_file(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def forbidden(*_: object, **__: object) -> Any:
            raise AssertionError("persistence or filesystem access")

        monkeypatch.setattr(app.database, "async_session_factory", forbidden)
        monkeypatch.setattr(AsyncSession, "__init__", forbidden)
        server = _server()
        server.add(OTHER_POOL, None)

        client = server.client()
        with monkeypatch.context() as files:
            files.setattr(builtins, "open", forbidden)
            files.setattr(io, "open", forbidden)
            files.setattr(os, "open", forbidden)
            results = await _examine(server, POOL, OTHER_POOL, client=client)

        assert results == [CONTENTS, NOTHING]


_MODULES: Final = (ibs_product_pool, ibs_primary, ibs_repository_http)
_FORBIDDEN_IMPORTS: Final = (
    "sqlalchemy",
    "redis",
    "structlog",
    "app.database",
    "app.models",
    "app.services.package_service",
    "os",
    "pathlib",
    "tempfile",
    "shutil",
    "io",
)


@pytest.mark.parametrize("module", _MODULES, ids=lambda module: module.__name__)
def test_module_imports_no_persistence_filesystem_or_logging_module(
    module: Any,
) -> None:
    """No database, Redis, or filesystem access; the IBS stage, not the pool
    examination, logs failed pools (D7)."""
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    imported = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    ] + [
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    ]

    assert imported
    for name in imported:
        for forbidden in _FORBIDDEN_IMPORTS:
            assert name != forbidden
            assert not name.startswith(f"{forbidden}.")
