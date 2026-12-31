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
- Repomd Contract > Compression: the row that the artifact location
  selects (`artifact_compression()`) fixes the accepted media types, the
  `Accept` header, the magic bytes, and the representation: exactly one
  gzip member, or exactly one Zstandard frame (RFC 8878) without a
  dictionary ID, skippable frame, or trailing data, whose declared content
  size equals the repomd open size and whose content checksum, when
  present, is verified;
- Resource and XML Safety: the `repomd.xml` transfer limit, the
  `Content-Length` rules, the Zstandard window limit checked from the
  frame header before decompression, and the bounded, checksummed
  decompression of an artifact (`ArtifactStream`) feeding a parser;
- Package Header > Request and Response (`fetch_package_header()`): one
  `GET` with `Range: bytes=0-{end - 1}`, repeated on the one compliant
  302, exactly HTTP 206 as `application/x-rpm` or `application/x-download`
  with the exact `Content-Range`, a `Content-Length` equal to the range
  end, and exactly that many body bytes; a range end above
  `PACKAGE_HEADER_MAX_BYTES` fails before the request;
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
from collections.abc import Callable, Mapping
from compression.zstd import DecompressionParameter, ZstdDecompressor, ZstdError
from dataclasses import dataclass
from typing import Final, Protocol
from urllib.parse import urlsplit

import httpx

from app.services.http_client import INFRA_FAILURE_TYPES, response_content_codings
from app.services.packages.ibs_repodata import (
    CHECKSUM_ALGORITHMS,
    PACKAGE_HEADER_MAX_BYTES,
    REPOMD_MAX_BYTES,
    ZSTD_MAX_WINDOW_BYTES,
    ArtifactIdentity,
    Compression,
    RepositoryDataError,
    artifact_compression,
)

REDIRECT_HOST: Final = "dist.suse.de"

REPOMD_MEDIA_TYPES: Final = frozenset({"application/xml", "text/xml"})
REPOMD_ACCEPT: Final = "application/xml, text/xml"
PACKAGE_HEADER_MEDIA_TYPES: Final = frozenset(
    {"application/x-rpm", "application/x-download"}
)
PACKAGE_HEADER_ACCEPT: Final = "application/x-rpm, application/x-download"
_CONTENT_RANGE: Final = re.compile(r"bytes 0-(0|[1-9][0-9]{0,19})/(0|[1-9][0-9]{0,19})")
_INVALID_LOCATION_ERROR: Final = "Invalid URL in location header"
_DECOMPRESS_CHUNK: Final = 1024 * 1024


@dataclass(frozen=True, slots=True)
class CompressionRow:
    """One row of the Compression table: the base media types and magic
    bytes that an artifact of the row must have, and the `Accept` header
    of its request, which lists those media types."""

    media_types: frozenset[str]
    accept: str
    magic: bytes


COMPRESSION_ROWS: Final[frozendict[Compression, CompressionRow]] = frozendict(
    {
        "gzip": CompressionRow(
            media_types=frozenset({"application/gzip", "application/x-gzip"}),
            accept="application/gzip, application/x-gzip",
            magic=b"\x1f\x8b",
        ),
        "zstd": CompressionRow(
            media_types=frozenset(
                {"application/zstd", "application/x-download", "text/xml"}
            ),
            accept="application/zstd, application/x-download, text/xml",
            magic=b"\x28\xb5\x2f\xfd",
        ),
    }
)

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
        """Download the artifact `identity` declares below `root`, feed its
        decompressed bytes to `sink`, and return `sink.close()`.

        The location selects the compression row. One compliant 302 is
        followed. The status, the media types of the row, `Content-Length`
        against `max_compressed` and the declared size, and every rule of
        `ArtifactStream` apply.
        """
        row = COMPRESSION_ROWS[artifact_compression(identity.location)]
        response = await self.open(
            httpx.URL(f"{root}/{identity.location}"),
            accept=row.accept,
            redirect_allowed=True,
        )
        try:
            if response.status_code != 200:
                raise RepositoryDataError(
                    "http_status", http_status=response.status_code
                )
            check_representation(response, row.media_types)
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

    async def fetch_package_header(self, root: str, location: str, end: int) -> bytes:
        """The first `end` bytes of the package at `location` below `root`.

        `location` is a validated package location and `end` the header
        range end of its `primary` entry. A range end above
        `PACKAGE_HEADER_MAX_BYTES` is a `resource_limit` failure before the
        request. One compliant 302 is followed with the same `Range`. Any
        status but 206 is an `http_status` failure before the body is read;
        the media type, the exact `Content-Range` (`bytes 0-{end - 1}/{total}`
        with `total >= end`), `Content-Length`, and the body length follow
        Package Header.
        """
        if end > PACKAGE_HEADER_MAX_BYTES:
            raise RepositoryDataError("resource_limit")
        response = await self.open(
            httpx.URL(f"{root}/{location}"),
            accept=PACKAGE_HEADER_ACCEPT,
            redirect_allowed=True,
            headers={"Range": f"bytes=0-{end - 1}"},
        )
        try:
            if response.status_code != 206:
                raise RepositoryDataError(
                    "http_status", http_status=response.status_code
                )
            check_representation(response, PACKAGE_HEADER_MEDIA_TYPES)
            ranges = response.headers.get_list("content-range")
            match = _CONTENT_RANGE.fullmatch(ranges[0]) if len(ranges) == 1 else None
            if match is None or int(match[1]) != end - 1 or int(match[2]) < end:
                raise RepositoryDataError("size")
            length = content_length(response)
            if length is not None and length != end:
                raise RepositoryDataError("size")
            body = bytearray()

            def consume(chunk: bytes) -> None:
                body.extend(chunk)
                if len(body) > end:
                    raise RepositoryDataError("size")

            await read_body(response, consume)
            if len(body) != end:
                raise RepositoryDataError("size")
        finally:
            await response.aclose()
        return bytes(body)

    async def open(
        self,
        url: httpx.URL,
        *,
        accept: str,
        redirect_allowed: bool,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        """Send an anonymous GET, applying the one-redirect rule.

        Only an artifact or a package header may follow one compliant 302,
        whose request repeats `headers`; any other redirect fails the
        repository. Returns the open streamed response; the caller closes
        it.
        """
        response = await self.send(url, accept=accept, headers=headers)
        status = response.status_code
        if status == 302 and redirect_allowed:
            target = await redirect_target(url, response)
            response = await self.send(target, accept=accept, headers=headers)
            status = response.status_code
            if 300 <= status < 400:
                await response.aclose()
                raise RepositoryDataError("redirect", http_status=status)
        elif 300 <= status < 400:
            await response.aclose()
            raise RepositoryDataError("redirect", http_status=status)
        return response

    async def send(
        self,
        url: httpx.URL,
        *,
        accept: str,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        await self._waiter.wait()
        # Built directly rather than through `build_request()`, which would
        # merge the client's default headers, query parameters, and cookies.
        request_headers = {"Accept": accept, "Accept-Encoding": "identity"}
        if headers:
            request_headers.update(headers)
        user_agent = self._client.headers.get("user-agent")
        if user_agent is not None:
            request_headers["User-Agent"] = user_agent
        request = httpx.Request(
            "GET",
            url,
            headers=request_headers,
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

    The location of `identity` selects the compression row. The compressed
    bytes must start with the magic bytes of that row (`content_type`
    otherwise), have the declared size, and be exactly one gzip member
    (magic, header, CRC, ISIZE) or one Zstandard frame (`ZstdFrame`)
    without trailing data; the decompressed bytes must have the declared
    open size; both checksums must match. `identity` has passed the repomd
    size and ratio limits, so bounding the open bytes by its open size
    enforces them while decompressing. Each decompressed step is fed to
    `sink`.
    """

    def __init__(self, identity: ArtifactIdentity, sink: ArtifactSink[T]) -> None:
        self._identity = identity
        self._sink = sink
        self._compressed = 0
        self._open = 0
        self._head = b""
        compression = artifact_compression(identity.location)
        self._magic = COMPRESSION_ROWS[compression].magic
        self._compressed_hash = hashlib.new(
            CHECKSUM_ALGORITHMS[identity.checksum_type][0]
        )
        self._open_hash = hashlib.new(
            CHECKSUM_ALGORITHMS[identity.open_checksum_type][0]
        )
        self._decoder: _Decoder = (
            ZstdFrame(identity.open_size) if compression == "zstd" else GzipMember()
        )

    def feed(self, chunk: bytes) -> None:
        self._compressed += len(chunk)
        if self._compressed > self._identity.size:
            raise RepositoryDataError("size")
        if len(self._head) < len(self._magic):
            self._head += chunk[: len(self._magic) - len(self._head)]
            if not self._magic.startswith(self._head):
                raise RepositoryDataError("content_type")
        self._compressed_hash.update(chunk)
        self._decoder.feed(chunk, self._accept)

    def close(self) -> T:
        identity = self._identity
        if self._compressed != identity.size:
            raise RepositoryDataError("size")
        self._decoder.close(self._accept)
        if self._open != identity.open_size:
            raise RepositoryDataError("size")
        if (
            self._compressed_hash.hexdigest() != identity.checksum
            or self._open_hash.hexdigest() != identity.open_checksum
        ):
            raise RepositoryDataError("checksum")
        return self._sink.close()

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


class _Decoder(Protocol):
    """The representation of one compression row.

    `feed()` passes every decompressed step of `data` to `accept`;
    `close()` passes the rest and fails unless the representation ended
    exactly at the last compressed byte.
    """

    def feed(self, data: bytes, accept: Callable[[bytes], None]) -> None: ...

    def close(self, accept: Callable[[bytes], None]) -> None: ...


class GzipMember:
    """Exactly one gzip member, decompressed in bounded steps (`gzip`)."""

    def __init__(self) -> None:
        # wbits 31: exactly one gzip member, header and trailer (CRC32,
        # ISIZE) verified by zlib.
        self._decompressor = zlib.decompressobj(wbits=31)

    def feed(self, data: bytes, accept: Callable[[bytes], None]) -> None:
        while data:
            if self._decompressor.eof:
                raise RepositoryDataError("gzip")
            accept(self._decompress(data))
            data = self._decompressor.unconsumed_tail
        if self._decompressor.unused_data:
            raise RepositoryDataError("gzip")

    def close(self, accept: Callable[[bytes], None]) -> None:
        while not self._decompressor.eof:
            output = self._decompress(b"")
            if not output:
                break
            accept(output)
        if not self._decompressor.eof or self._decompressor.unused_data:
            raise RepositoryDataError("gzip")

    def _decompress(self, data: bytes) -> bytes:
        try:
            return self._decompressor.decompress(data, _DECOMPRESS_CHUNK)
        except zlib.error:
            raise RepositoryDataError("gzip") from None


# Frame_Header_Descriptor (RFC 8878, 3.1.1.1.1) and its field sizes.
_FCS_FIELD_SIZES: Final = (0, 2, 4, 8)
_DICTIONARY_ID_FIELD_SIZES: Final = (0, 1, 2, 4)
_SINGLE_SEGMENT_FLAG: Final = 0x20
_RESERVED_BIT: Final = 0x08
_CONTENT_CHECKSUM_FLAG: Final = 0x04
_DICTIONARY_ID_FLAG: Final = 0x03
_ZSTD_MAGIC_LENGTH: Final = 4
_ZSTD_WINDOW_LOG_MAX: Final = ZSTD_MAX_WINDOW_BYTES.bit_length() - 1


@dataclass(frozen=True, slots=True)
class ZstdFrameHeader:
    """The fields of a Zstandard frame header (RFC 8878, Frame Header).

    `length` counts the magic number too. `window_size` is decoded from the
    window descriptor, or, for a single-segment frame, which has none, is
    its frame content size. `content_size` is `None` when the frame does
    not declare one.
    """

    length: int
    window_size: int
    content_size: int | None
    has_dictionary_id: bool
    reserved_bit: bool
    content_checksum: bool


def parse_zstd_frame_header(data: bytes) -> ZstdFrameHeader | None:
    """Decode the frame header at the start of `data`, or `None` while
    `data` is too short to hold it.

    `data` starts with the Zstandard magic number, which the caller has
    checked. The standard library does not report the window size, so the
    header is read here.
    """
    position = _ZSTD_MAGIC_LENGTH
    if len(data) <= position:
        return None
    descriptor = data[position]
    position += 1
    single_segment = bool(descriptor & _SINGLE_SEGMENT_FLAG)
    content_size_flag = descriptor >> 6
    content_size_bytes = _FCS_FIELD_SIZES[content_size_flag]
    if content_size_flag == 0 and single_segment:
        content_size_bytes = 1
    window_size = 0
    if not single_segment:
        if len(data) <= position:
            return None
        window_descriptor = data[position]
        position += 1
        window_base = 1 << (10 + (window_descriptor >> 3))
        window_size = window_base + (window_base >> 3) * (window_descriptor & 0x07)
    position += _DICTIONARY_ID_FIELD_SIZES[descriptor & _DICTIONARY_ID_FLAG]
    end = position + content_size_bytes
    if len(data) < end:
        return None
    content_size: int | None = None
    if content_size_bytes:
        content_size = int.from_bytes(data[position:end], "little")
        if content_size_bytes == 2:
            content_size += 256
    if single_segment:
        assert content_size is not None
        window_size = content_size
    return ZstdFrameHeader(
        length=end,
        window_size=window_size,
        content_size=content_size,
        has_dictionary_id=bool(descriptor & _DICTIONARY_ID_FLAG),
        reserved_bit=bool(descriptor & _RESERVED_BIT),
        content_checksum=bool(descriptor & _CONTENT_CHECKSUM_FLAG),
    )


class ZstdFrame:
    """Exactly one Zstandard frame, decompressed in bounded steps.

    The frame header is buffered until complete and checked before any
    decompression: a reserved bit or a dictionary ID is a `zstd` failure, a
    window over `ZSTD_MAX_WINDOW_BYTES` a `resource_limit` failure, and a
    declared content size other than `open_size` a `size` failure. The
    decoder's own window limit is the same, as a second bound. A frame
    content checksum is verified by the decoder. Corrupt data, truncation,
    and any byte after the frame, including a second or skippable frame
    and zero padding, are `zstd` failures.
    """

    def __init__(self, open_size: int) -> None:
        self._open_size = open_size
        self._header = b""
        self._decompressor: ZstdDecompressor | None = None

    def feed(self, data: bytes, accept: Callable[[bytes], None]) -> None:
        if self._decompressor is None:
            self._header += data
            header = parse_zstd_frame_header(self._header)
            if header is None:
                return
            self._check(header)
            self._decompressor = ZstdDecompressor(
                options={DecompressionParameter.window_log_max: _ZSTD_WINDOW_LOG_MAX}
            )
            data, self._header = self._header, b""
        self._decompress(self._decompressor, data, accept)

    def close(self, accept: Callable[[bytes], None]) -> None:
        decompressor = self._decompressor
        if decompressor is None or not decompressor.eof:
            raise RepositoryDataError("zstd")

    def _check(self, header: ZstdFrameHeader) -> None:
        if header.reserved_bit or header.has_dictionary_id:
            raise RepositoryDataError("zstd")
        if header.window_size > ZSTD_MAX_WINDOW_BYTES:
            raise RepositoryDataError("resource_limit")
        if header.content_size is not None and header.content_size != self._open_size:
            raise RepositoryDataError("size")

    @staticmethod
    def _decompress(
        decompressor: ZstdDecompressor,
        data: bytes,
        accept: Callable[[bytes], None],
    ) -> None:
        if decompressor.eof:
            if data:
                raise RepositoryDataError("zstd")
            return
        try:
            output = decompressor.decompress(data, _DECOMPRESS_CHUNK)
            accept(output)
            # The decoder keeps unconsumed input; drain it in bounded steps.
            while output and not decompressor.eof and not decompressor.needs_input:
                output = decompressor.decompress(b"", _DECOMPRESS_CHUNK)
                accept(output)
        except ZstdError:
            raise RepositoryDataError("zstd") from None
        if decompressor.eof and decompressor.unused_data:
            raise RepositoryDataError("zstd")
