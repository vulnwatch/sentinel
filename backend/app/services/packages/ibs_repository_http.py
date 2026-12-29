"""Anonymous HTTP access to IBS Product repositories.

The request, redirect, representation, and bounded-download machinery
shared by the update repositories of the advisory evidence
(`ibs_product_download`) and the pool repositories of the Product GA
evidence (`ibs_product_pool`), implementing
docs/features/integrations/product-repository-downloads.md:

- Download Origin: anonymous requests; no
  credential, `Authorization` header, cookie, default header, or query
  parameter of the caller's client is sent;
- HTTP and Redirect Contract: `Accept-Encoding: identity`, no declared
  content coding, media types checked in linear time, and at most one
  manually validated 302 of an artifact to `dist.suse.de` with an
  identical path (`repomd.xml` is never redirected);
- Resource and XML Safety: the `repomd.xml` transfer limit, the
  `Content-Length` rules, and the bounded, checksummed, single-member gzip
  decompression of an artifact (`ArtifactStream`) feeding a parser;
- docs/features/packages/ibs-product-release-detection.md, Fetcher:
  Request Delay: every request, a redirect included, first waits on the
  caller's spacing state.

No function performs database, Redis, or filesystem access. Only the
specified failure classes become `RepositoryDataError`; cancellation,
`SoftTimeLimitExceeded`, `MemoryError`, and programming errors propagate.
"""

from __future__ import annotations

import hashlib
import re
import zlib
from collections.abc import Callable
from typing import Final, Protocol
from urllib.parse import urlsplit

import httpx

from app.services.http_client import INFRA_FAILURE_TYPES, response_content_codings
from app.services.packages.ibs_repodata import (
    CHECKSUM_ALGORITHMS,
    REPOMD_MAX_BYTES,
    ArtifactIdentity,
    RepositoryDataError,
)

REDIRECT_HOST: Final = "dist.suse.de"

REPOMD_MEDIA_TYPES: Final = frozenset({"application/xml", "text/xml"})
GZIP_MEDIA_TYPES: Final = frozenset({"application/gzip", "application/x-gzip"})
REPOMD_ACCEPT: Final = "application/xml, text/xml"
GZIP_ACCEPT: Final = "application/gzip, application/x-gzip"
_GZIP_MAGIC: Final = b"\x1f\x8b"
_INVALID_LOCATION_ERROR: Final = "Invalid URL in location header"
_DECOMPRESS_CHUNK: Final = 1024 * 1024

# RFC 9110 media-type grammar: type "/" subtype *( OWS ";" OWS parameter ).
# The quantifiers on whitespace and on the parameter repetition are
# possessive: they never give back what they matched, so a value that does
# not match fails in time linear in its length instead of trying every
# split of its whitespace between repetitions. The accepted values are
# unchanged: whitespace can be followed only by ";" or a parameter name,
# and a repetition only by another one or the end of the value.
_TOKEN: Final = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"  # noqa: S105 — RFC 9110 token grammar, not a credential
_QUOTED: Final = (
    r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*"'
)
_MEDIA_TYPE: Final = re.compile(
    rf"({_TOKEN})/({_TOKEN})"
    rf"(?:[ \t]*+;[ \t]*+(?:{_TOKEN}=(?:{_TOKEN}|{_QUOTED}))?)*+"
)
_SAFE_PATH_SEGMENT: Final = re.compile(r"[^\x00-\x20\x7f-\xff%\\/]+")


class RequestWaiter(Protocol):
    """The caller's request spacing (`ibs_product_download.RequestSpacer`)."""

    async def wait(self) -> None: ...


class ArtifactSink[T](Protocol):
    """An incremental parser of a decompressed artifact."""

    def feed(self, data: bytes) -> None: ...

    def close(self) -> T: ...


class RepositoryHTTP:
    """Anonymous repository requests through the caller's HTTP client.

    `client` supplies the transport (TLS, shared retries), the timeout, and
    the `User-Agent`; requests are built independently of its other
    defaults, and redirects are never followed automatically. `waiter` is
    awaited before every request.
    """

    def __init__(self, client: httpx.AsyncClient, waiter: RequestWaiter) -> None:
        self._client = client
        self._waiter = waiter

    async def fetch_repomd(self, root: str) -> bytes | None:
        """The complete `repomd.xml` body below `root`, or `None` for 404.

        No redirect is allowed; every other non-200 status, the media type,
        the transfer limit, and `Content-Length` fail the repository.
        """
        response = await self.open(
            httpx.URL(f"{root}/repodata/repomd.xml"),
            accept=REPOMD_ACCEPT,
            redirect_allowed=False,
        )
        try:
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise RepositoryDataError(
                    "http_status", http_status=response.status_code
                )
            check_representation(response, REPOMD_MEDIA_TYPES)
            length = content_length(response)
            if length is not None and length > REPOMD_MAX_BYTES:
                raise RepositoryDataError("resource_limit")
            body = bytearray()

            def consume(chunk: bytes) -> None:
                body.extend(chunk)
                if len(body) > REPOMD_MAX_BYTES:
                    raise RepositoryDataError("resource_limit")

            await read_body(response, consume)
            if length is not None and len(body) != length:
                raise RepositoryDataError("size")
        finally:
            await response.aclose()
        return bytes(body)

    async def fetch_artifact[T](
        self,
        root: str,
        identity: ArtifactIdentity,
        sink: ArtifactSink[T],
        *,
        max_compressed: int,
    ) -> T:
        """Download the gzip artifact `identity` declares below `root`,
        feed its decompressed bytes to `sink`, and return `sink.close()`.

        One compliant 302 is followed. The status, the gzip media type,
        `Content-Length` against `max_compressed` and the declared size,
        and every rule of `ArtifactStream` apply.
        """
        response = await self.open(
            httpx.URL(f"{root}/{identity.location}"),
            accept=GZIP_ACCEPT,
            redirect_allowed=True,
        )
        try:
            if response.status_code != 200:
                raise RepositoryDataError(
                    "http_status", http_status=response.status_code
                )
            check_representation(response, GZIP_MEDIA_TYPES)
            length = content_length(response)
            if length is not None:
                if length > max_compressed:
                    raise RepositoryDataError("resource_limit")
                if length != identity.size:
                    raise RepositoryDataError("size")
            stream = ArtifactStream(identity, sink)
            await read_body(response, stream.feed)
            return stream.close()
        finally:
            await response.aclose()

    async def open(
        self, url: httpx.URL, *, accept: str, redirect_allowed: bool
    ) -> httpx.Response:
        """Send an anonymous GET, applying the one-redirect rule.

        Only an artifact may follow one compliant 302; any other redirect
        fails the repository. Returns the open streamed response; the
        caller closes it.
        """
        response = await self.send(url, accept=accept)
        status = response.status_code
        if status == 302 and redirect_allowed:
            target = await redirect_target(url, response)
            response = await self.send(target, accept=accept)
            status = response.status_code
            if 300 <= status < 400:
                await response.aclose()
                raise RepositoryDataError("redirect", http_status=status)
        elif 300 <= status < 400:
            await response.aclose()
            raise RepositoryDataError("redirect", http_status=status)
        return response

    async def send(self, url: httpx.URL, *, accept: str) -> httpx.Response:
        await self._waiter.wait()
        # Built directly rather than through `build_request()`, which would
        # merge the client's default headers, query parameters, and cookies.
        headers = {"Accept": accept, "Accept-Encoding": "identity"}
        user_agent = self._client.headers.get("user-agent")
        if user_agent is not None:
            headers["User-Agent"] = user_agent
        request = httpx.Request(
            "GET",
            url,
            headers=headers,
            extensions={"timeout": self._client.timeout.as_dict()},
        )
        try:
            return await self._client.send(
                request, auth=None, stream=True, follow_redirects=False
            )
        except httpx.TimeoutException:
            raise RepositoryDataError("timeout") from None
        except httpx.RemoteProtocolError as exc:
            # httpx builds the next request of every redirect response, even
            # when not following it, and reports an unparseable `Location`
            # this way after closing the response.
            if str(exc).startswith(_INVALID_LOCATION_ERROR):
                raise RepositoryDataError("redirect") from None
            raise RepositoryDataError("transport") from None
        except INFRA_FAILURE_TYPES:
            raise RepositoryDataError("transport") from None


async def redirect_target(source: httpx.URL, response: httpx.Response) -> httpx.URL:
    """Validate a 302 `Location` and return the target URL.

    The target must be one absolute `https://dist.suse.de` URL without
    port, user information, query, or fragment, whose path is
    byte-identical to the source path and safe.
    """
    locations = response.headers.get_list("location")
    await response.aclose()
    if len(locations) != 1:
        raise RepositoryDataError("redirect", http_status=302)
    location = locations[0]
    source_path = source.raw_path.decode("ascii")
    try:
        parts = urlsplit(location)
    except ValueError:
        raise RepositoryDataError("redirect", http_status=302) from None
    if (
        any(ord(character) <= 0x20 or ord(character) >= 0x7F for character in location)
        or "?" in location
        or "#" in location
        or parts.scheme != "https"
        or parts.netloc != REDIRECT_HOST
        or parts.path != source_path
        or not _is_safe_path(parts.path)
    ):
        raise RepositoryDataError("redirect", http_status=302)
    return source.copy_with(scheme="https", host=REDIRECT_HOST, port=None)


def _is_safe_path(path: str) -> bool:
    segments = path.split("/")
    return (
        path.startswith("/")
        and len(segments) > 1
        and all(
            segment not in (".", "..") and _SAFE_PATH_SEGMENT.fullmatch(segment)
            for segment in segments[1:]
        )
    )


def check_representation(response: httpx.Response, accepted: frozenset[str]) -> None:
    """Fail as `content_type` unless the body declares no content coding
    and its base media type is in `accepted`. Checked before the body is
    read, so the shared client's read-time rejection of a content coding
    it does not permit never reaches `read_body`."""
    if response_content_codings(response.headers):
        raise RepositoryDataError("content_type")
    values = response.headers.get_list("content-type")
    if len(values) != 1:
        raise RepositoryDataError("content_type")
    match = _MEDIA_TYPE.fullmatch(values[0])
    if match is None or f"{match[1]}/{match[2]}".lower() not in accepted:
        raise RepositoryDataError("content_type")


def content_length(response: httpx.Response) -> int | None:
    """The single non-negative decimal `Content-Length`, if present."""
    values = response.headers.get_list("content-length")
    if not values:
        return None
    if len(values) != 1 or not (values[0].isascii() and values[0].isdigit()):
        raise RepositoryDataError("size")
    return int(values[0])


async def read_body(response: httpx.Response, consume: Callable[[bytes], None]) -> None:
    """Pass the undecoded body to `consume`; an interrupted body is a
    transport or timeout failure."""
    try:
        async for chunk in response.aiter_raw():
            consume(chunk)
    except httpx.TimeoutException:
        raise RepositoryDataError("timeout") from None
    except INFRA_FAILURE_TYPES:
        raise RepositoryDataError("transport") from None


class ArtifactStream[T]:
    """Bounded decompression, checksums, and parsing of one artifact.

    The compressed bytes must be exactly one gzip member (magic, header,
    CRC, ISIZE) of the declared size without trailing data; the
    decompressed bytes must have the declared open size; both checksums
    must match. `identity` has passed the repomd size and ratio limits, so
    bounding the open bytes by its open size enforces them while
    decompressing. Each decompressed step is fed to `sink`.
    """

    def __init__(self, identity: ArtifactIdentity, sink: ArtifactSink[T]) -> None:
        self._identity = identity
        self._sink = sink
        self._compressed = 0
        self._open = 0
        self._head = b""
        self._compressed_hash = hashlib.new(
            CHECKSUM_ALGORITHMS[identity.checksum_type][0]
        )
        self._open_hash = hashlib.new(
            CHECKSUM_ALGORITHMS[identity.open_checksum_type][0]
        )
        # wbits 31: exactly one gzip member, header and trailer (CRC32,
        # ISIZE) verified by zlib.
        self._decompressor = zlib.decompressobj(wbits=31)

    def feed(self, chunk: bytes) -> None:
        self._compressed += len(chunk)
        if self._compressed > self._identity.size:
            raise RepositoryDataError("size")
        if len(self._head) < len(_GZIP_MAGIC):
            self._head += chunk[: len(_GZIP_MAGIC) - len(self._head)]
            if not _GZIP_MAGIC.startswith(self._head):
                raise RepositoryDataError("content_type")
        self._compressed_hash.update(chunk)
        data = chunk
        while data:
            if self._decompressor.eof:
                raise RepositoryDataError("gzip")
            self._accept(self._decompress(data))
            data = self._decompressor.unconsumed_tail
        if self._decompressor.unused_data:
            raise RepositoryDataError("gzip")

    def close(self) -> T:
        identity = self._identity
        if self._compressed != identity.size:
            raise RepositoryDataError("size")
        while not self._decompressor.eof:
            output = self._decompress(b"")
            if not output:
                break
            self._accept(output)
        if not self._decompressor.eof or self._decompressor.unused_data:
            raise RepositoryDataError("gzip")
        if self._open != identity.open_size:
            raise RepositoryDataError("size")
        if (
            self._compressed_hash.hexdigest() != identity.checksum
            or self._open_hash.hexdigest() != identity.open_checksum
        ):
            raise RepositoryDataError("checksum")
        return self._sink.close()

    def _decompress(self, data: bytes) -> bytes:
        try:
            return self._decompressor.decompress(data, _DECOMPRESS_CHUNK)
        except zlib.error:
            raise RepositoryDataError("gzip") from None

    def _accept(self, output: bytes) -> None:
        if not output:
            return
        self._open += len(output)
        # `open_size` is within the absolute and ratio limits (repomd
        # contract), so this bound enforces both while decompressing.
        if self._open > self._identity.open_size:
            raise RepositoryDataError("size")
        self._open_hash.update(output)
        self._sink.feed(output)
