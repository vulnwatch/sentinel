"""Tests for zstd and SHA-512 Product repository artifacts.

Contract under test: docs/features/integrations/product-repository-downloads.md
(HTTP and Redirect Contract: the media types and magic bytes of the
selected compression row; Repomd Contract > Checksums, the `sha512` row,
and Compression: the row that the location selects, the Zstandard
representation, and its failure categories; Resource and XML Safety: the
Zstandard window limit checked before decompression, also of a
single-segment frame, and the primary limits; Examination Outcomes), and
docs/features/packages/ibs-product-release-detection.md (Accepted
Limitations, Other compressions: an IBS update repository reads every
accepted compression, and a location that does not end in `.zst` is read
as gzip).

The frame header parser and the decoder are pure; the composed boundary
(`ProductRepositoryDownloads` for `updateinfo`, `RepositoryHTTP` with
`parse_repomd(..., "primary")` for `primary`) runs through
`httpx.MockTransport` with fictional repositories from
`tests/support/ibs_download.py`. No network, database, or Redis is used.
The live shapes are asserted by `test_git_product_repository_contract.py`.
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Iterator
from typing import Final

import httpx
import pytest

from app.services.packages.ibs_primary import PrimaryParser
from app.services.packages.ibs_product_download import (
    ProductReleaseIncomplete,
    ProductReleaseMatch,
    ProductReleaseObservation,
    RequestSpacer,
)
from app.services.packages.ibs_repodata import (
    PRIMARY_MAX_COMPRESSED_BYTES,
    PRIMARY_MAX_OPEN_BYTES,
    UPDATEINFO_MAX_COMPRESSED_BYTES,
    UPDATEINFO_MAX_OPEN_BYTES,
    ZSTD_MAX_WINDOW_BYTES,
    ArtifactIdentity,
    RepositoryDataError,
    RepositoryFailureCategory,
    artifact_compression,
    max_compressed_bytes,
    parse_repomd,
)
from app.services.packages.ibs_repository_http import (
    COMPRESSION_ROWS,
    ArtifactStream,
    RepositoryHTTP,
    ZstdFrame,
    ZstdFrameHeader,
    parse_zstd_frame_header,
)
from tests.support.ibs_download import (
    DEFAULT_CVE,
    DEFAULT_PACKAGE,
    REDIRECT_HOST,
    TEST_BASE_URL,
    Artifact,
    DownloadServer,
    StreamedBody,
    advisory,
    artifact,
    artifact_response,
    candidate,
    gzip_member,
    observe,
    repomd_document,
    streamed_response,
    unread_response,
    updateinfo_data,
    updateinfo_document,
    xml_response,
    zstd_artifact,
    zstd_frame,
)
from tests.support.ibs_pool import (
    binary_entry,
    pool_path,
    pool_repomd,
    primary_data,
    primary_document,
)

pytestmark = pytest.mark.unit

REPO: Final = "SUSE:Updates:Example:1:x86_64"
POOL: Final = "SUSE:Products:Example:1:x86_64"
MATCH_ID: Final = "SUSE-Example-2024-1"
DOCUMENT: Final = updateinfo_document(
    advisory(MATCH_ID, cves=[DEFAULT_CVE], sources=[DEFAULT_PACKAGE])
)
MAGIC: Final = b"\x28\xb5\x2f\xfd"
LIVE_HEADER: Final = MAGIC + b"\x00\x60"
SKIPPABLE: Final = b"\x50\x2a\x4d\x18" + (4).to_bytes(4, "little") + b"skip"
ZSTD_ACCEPT: Final = "application/zstd, application/x-download, text/xml"
GZIP_ACCEPT: Final = "application/gzip, application/x-gzip"
MIB: Final = 1024 * 1024


def _blocks(frame: bytes) -> bytes:
    """The blocks of a frame with the live header (no content size)."""
    assert frame.startswith(LIVE_HEADER)
    return frame[len(LIVE_HEADER) :]


def _content_size_header(window_descriptor: int, content_size: int) -> bytes:
    """A frame header with a window descriptor and a 2-byte content size
    (Frame_Content_Size_flag 1, not single-segment)."""
    return (
        MAGIC
        + bytes([0x40, window_descriptor])
        + (content_size - 256).to_bytes(2, "little")
    )


def _server(item: Artifact, *, direct: bool = False) -> DownloadServer:
    server = DownloadServer()
    server.add(REPO, item, direct=direct)
    return server


async def _observe(server: DownloadServer) -> ProductReleaseObservation:
    async with server.client() as client:
        [outcome] = await observe(client, candidate(current=[REPO]))
    return outcome


def _assert_matched(outcome: ProductReleaseObservation) -> None:
    assert isinstance(outcome, ProductReleaseMatch)
    assert outcome.advisory_id == MATCH_ID


def _assert_failed(
    outcome: ProductReleaseObservation, category: RepositoryFailureCategory
) -> None:
    assert outcome == ProductReleaseIncomplete(
        repository=REPO, reason_category=category
    )


def _dist_url(server: DownloadServer, item: Artifact) -> str:
    return server.artifact_url(REPO, item, host=REDIRECT_HOST)


def _serve(server: DownloadServer, item: Artifact, content_type: str) -> None:
    """Serve the artifact of `item` from `dist.suse.de` as `content_type`."""
    server.script(
        _dist_url(server, item),
        lambda _: unread_response(
            200, [("Content-Type", content_type)], item.compressed
        ),
    )


def _artifact_requests(server: DownloadServer, item: Artifact) -> list[httpx.Request]:
    return [r for r in server.requests if r.url.path.endswith(item.href)]


def _identity(
    compressed: bytes,
    open_bytes: bytes,
    *,
    location: str = "repodata/example-updateinfo.xml.zst",
    open_size: int | None = None,
) -> ArtifactIdentity:
    return ArtifactIdentity(
        location=location,
        checksum_type="sha512",
        checksum=hashlib.sha512(compressed).hexdigest(),
        open_checksum_type="sha512",
        open_checksum=hashlib.sha512(open_bytes).hexdigest(),
        size=len(compressed),
        open_size=len(open_bytes) if open_size is None else open_size,
        timestamp=1_782_862_012,
    )


class _Collect:
    """An `ArtifactSink` that records every decompressed step."""

    def __init__(self) -> None:
        self.steps: list[bytes] = []

    def feed(self, data: bytes) -> None:
        self.steps.append(data)

    def close(self) -> bytes:
        return b"".join(self.steps)


def _stream(
    identity: ArtifactIdentity, compressed: bytes, *, chunk: int | None = None
) -> bytes:
    stream = ArtifactStream(identity, _Collect())
    size = chunk or max(len(compressed), 1)
    for offset in range(0, len(compressed), size):
        stream.feed(compressed[offset : offset + size])
    return stream.close()


def _stream_failure(
    identity: ArtifactIdentity, compressed: bytes, *, chunk: int | None = None
) -> str:
    with pytest.raises(RepositoryDataError) as caught:
        _stream(identity, compressed, chunk=chunk)
    return caught.value.category


def _chunks(data: bytes, size: int) -> Iterator[bytes]:
    for offset in range(0, len(data), size):
        yield data[offset : offset + size]


# ---------------------------------------------------------------------------
# Compression selection and constants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("location", "compression"),
    [
        ("repodata/abc-updateinfo.xml.zst", "zstd"),
        ("repodata/abc-primary.xml.zst", "zstd"),
        ("repodata/x.zst", "zstd"),
        ("repodata/abc-updateinfo.xml.gz", "gzip"),
        ("repodata/updateinfo.xml", "gzip"),
        ("repodata/updateinfo.xml.xz", "gzip"),
        ("repodata/updateinfo.xml.ZST", "gzip"),
        ("repodata/updateinfo.xml.zstd", "gzip"),
        ("repodata/updateinfo.zst.gz", "gzip"),
        ("repodata/a.zst/updateinfo.xml.gz", "gzip"),
    ],
)
def test_location_selects_the_compression_row(location: str, compression: str) -> None:
    assert artifact_compression(location) == compression


def test_compression_rows_match_the_specification() -> None:
    gzip_row, zstd_row = COMPRESSION_ROWS["gzip"], COMPRESSION_ROWS["zstd"]

    assert gzip_row.media_types == {"application/gzip", "application/x-gzip"}
    assert gzip_row.magic == b"\x1f\x8b"
    assert gzip_row.accept == GZIP_ACCEPT
    assert zstd_row.media_types == {
        "application/zstd",
        "application/x-download",
        "text/xml",
    }
    assert zstd_row.magic == MAGIC
    assert zstd_row.accept == ZSTD_ACCEPT


def test_zstd_window_limit_matches_the_specification() -> None:
    assert ZSTD_MAX_WINDOW_BYTES == 128 * MIB


def test_compressed_limits_are_those_of_each_data_type() -> None:
    assert max_compressed_bytes("updateinfo") == UPDATEINFO_MAX_COMPRESSED_BYTES
    assert max_compressed_bytes("primary") == PRIMARY_MAX_COMPRESSED_BYTES


# ---------------------------------------------------------------------------
# Frame header (RFC 8878, Frame Header)
# ---------------------------------------------------------------------------


class TestFrameHeader:
    def test_live_header_has_a_4_mib_window_and_no_optional_field(self) -> None:
        assert parse_zstd_frame_header(LIVE_HEADER) == ZstdFrameHeader(
            length=6,
            window_size=4 * MIB,
            content_size=None,
            has_dictionary_id=False,
            reserved_bit=False,
            content_checksum=False,
        )

    @pytest.mark.parametrize("length", [4, 5])
    def test_incomplete_header_is_not_decoded(self, length: int) -> None:
        assert parse_zstd_frame_header(LIVE_HEADER[:length]) is None

    @pytest.mark.parametrize(
        ("descriptor", "field", "expected"),
        [
            pytest.param(0x20, b"\x07", 7, id="single-segment-1-byte"),
            pytest.param(0x60, (744).to_bytes(2, "little"), 1000, id="2-byte-plus-256"),
            pytest.param(0xA0, (70_000).to_bytes(4, "little"), 70_000, id="4-byte"),
            pytest.param(0xE0, (2**33).to_bytes(8, "little"), 2**33, id="8-byte"),
        ],
    )
    def test_single_segment_window_is_its_content_size(
        self, descriptor: int, field: bytes, expected: int
    ) -> None:
        data = MAGIC + bytes([descriptor]) + field

        header = parse_zstd_frame_header(data)

        assert header is not None
        assert (header.length, header.window_size, header.content_size) == (
            len(data),
            expected,
            expected,
        )
        assert parse_zstd_frame_header(data[:-1]) is None

    @pytest.mark.parametrize(
        ("window_descriptor", "window_size"),
        [
            pytest.param(0x00, 1024, id="minimum"),
            pytest.param(0x07, 1024 + 7 * 128, id="mantissa"),
            pytest.param(0x88, 128 * MIB, id="at-limit"),
            pytest.param(0x89, 128 * MIB + 16 * MIB, id="over-limit"),
            pytest.param(0xFF, (1 << 41) + 7 * (1 << 38), id="maximum"),
        ],
    )
    def test_window_descriptor_is_decoded(
        self, window_descriptor: int, window_size: int
    ) -> None:
        header = parse_zstd_frame_header(MAGIC + bytes([0x00, window_descriptor]))

        assert header is not None
        assert header.window_size == window_size

    def test_content_size_beside_a_window_descriptor_is_decoded(self) -> None:
        data = _content_size_header(0x60, 1000)

        header = parse_zstd_frame_header(data)

        assert header is not None
        assert (header.window_size, header.content_size) == (4 * MIB, 1000)

    @pytest.mark.parametrize(("flag", "size"), [(1, 1), (2, 2), (3, 4)])
    def test_dictionary_id_field_is_skipped_and_reported(
        self, flag: int, size: int
    ) -> None:
        data = MAGIC + bytes([0x20 | flag]) + b"\x01" * size + b"\x09"

        header = parse_zstd_frame_header(data)

        assert header is not None
        assert header.has_dictionary_id
        assert (header.length, header.content_size) == (len(data), 9)
        assert parse_zstd_frame_header(data[:-1]) is None

    def test_reserved_bit_and_checksum_flag_are_reported(self) -> None:
        header = parse_zstd_frame_header(MAGIC + b"\x0c\x60")

        assert header is not None
        assert header.reserved_bit
        assert header.content_checksum

    def test_unused_bit_is_ignored(self) -> None:
        assert parse_zstd_frame_header(MAGIC + b"\x10\x60") == (
            parse_zstd_frame_header(LIVE_HEADER)
        )


# ---------------------------------------------------------------------------
# Zstandard representation through the decoder
# ---------------------------------------------------------------------------


class TestZstdRepresentation:
    @pytest.mark.parametrize(
        ("content_size", "checksum"),
        [(False, False), (True, False), (False, True), (True, True)],
    )
    def test_one_frame_with_and_without_optional_fields_is_accepted(
        self, content_size: bool, checksum: bool
    ) -> None:
        frame = zstd_frame(DOCUMENT, content_size=content_size, checksum=checksum)

        assert _stream(_identity(frame, DOCUMENT), frame) == DOCUMENT

    def test_content_size_of_a_frame_that_is_not_single_segment_is_accepted(
        self,
    ) -> None:
        frame = _content_size_header(0x60, len(DOCUMENT)) + _blocks(
            zstd_frame(DOCUMENT)
        )
        header = parse_zstd_frame_header(frame)
        assert header is not None
        assert header.content_size == len(DOCUMENT)

        assert _stream(_identity(frame, DOCUMENT), frame) == DOCUMENT

    def test_window_at_the_limit_is_accepted(self) -> None:
        frame = _content_size_header(0x88, len(DOCUMENT)) + _blocks(
            zstd_frame(DOCUMENT)
        )

        assert _stream(_identity(frame, DOCUMENT), frame) == DOCUMENT

    @pytest.mark.parametrize("chunk", [1, 3, 5, 7])
    def test_header_split_across_chunks_is_accepted(self, chunk: int) -> None:
        frame = zstd_frame(DOCUMENT, content_size=True, checksum=True)

        assert _stream(_identity(frame, DOCUMENT), frame, chunk=chunk) == DOCUMENT

    def test_large_output_is_decompressed_in_bounded_steps(self) -> None:
        open_bytes = b"<x/>" * (3 * MIB)
        frame = zstd_frame(open_bytes)
        sink = _Collect()
        decoder = ZstdFrame(len(open_bytes))

        decoder.feed(frame, sink.feed)
        decoder.close(sink.feed)

        assert sink.close() == open_bytes
        assert len(sink.steps) > 1
        assert max(len(step) for step in sink.steps) <= MIB

    def test_decompressed_bytes_beyond_open_size_abort_while_decoding(self) -> None:
        open_bytes = b"<x/>" * (3 * MIB)
        frame = zstd_frame(open_bytes)
        sink = _Collect()
        stream = ArtifactStream(
            _identity(frame, open_bytes, open_size=len(open_bytes) - 1), sink
        )

        with pytest.raises(RepositoryDataError) as caught:
            stream.feed(frame)

        assert caught.value.category == "size"
        assert sum(len(step) for step in sink.steps) < len(open_bytes)

    def test_decompressed_bytes_short_of_open_size_is_size(self) -> None:
        frame = zstd_frame(DOCUMENT)
        identity = _identity(frame, DOCUMENT, open_size=len(DOCUMENT) + 1)

        assert _stream_failure(identity, frame) == "size"

    @pytest.mark.parametrize(
        ("compressed", "category"),
        [
            pytest.param(
                MAGIC + b"\x08\x60" + _blocks(zstd_frame(DOCUMENT)),
                "zstd",
                id="reserved-bit",
            ),
            pytest.param(
                MAGIC + b"\x01\x60\x07" + _blocks(zstd_frame(DOCUMENT)),
                "zstd",
                id="dictionary-id",
            ),
            pytest.param(
                MAGIC + b"\x02\x60\x00\x00" + _blocks(zstd_frame(DOCUMENT)),
                "zstd",
                id="dictionary-id-field-zero",
            ),
            pytest.param(
                _content_size_header(0x89, len(DOCUMENT))
                + _blocks(zstd_frame(DOCUMENT)),
                "resource_limit",
                id="window-over-limit",
            ),
            pytest.param(
                _content_size_header(0x60, len(DOCUMENT) + 1)
                + _blocks(zstd_frame(DOCUMENT)),
                "size",
                id="content-size-differs",
            ),
            pytest.param(
                zstd_frame(DOCUMENT, checksum=True)[:-1]
                + bytes([zstd_frame(DOCUMENT, checksum=True)[-1] ^ 0x01]),
                "zstd",
                id="wrong-content-checksum",
            ),
            pytest.param(
                LIVE_HEADER
                + bytes([_blocks(zstd_frame(DOCUMENT))[0] | 0x06])
                + _blocks(zstd_frame(DOCUMENT))[1:],
                "zstd",
                id="reserved-block-type",
            ),
            pytest.param(
                zstd_frame(DOCUMENT) + zstd_frame(DOCUMENT), "zstd", id="second-frame"
            ),
            pytest.param(
                zstd_frame(DOCUMENT) + SKIPPABLE, "zstd", id="skippable-frame-after"
            ),
            pytest.param(
                SKIPPABLE + zstd_frame(DOCUMENT),
                "content_type",
                id="skippable-frame-first",
            ),
            pytest.param(zstd_frame(DOCUMENT) + b"\x00" * 8, "zstd", id="zero-padding"),
            pytest.param(zstd_frame(DOCUMENT) + b"junk", "zstd", id="trailing-bytes"),
            pytest.param(zstd_frame(DOCUMENT)[:-3], "zstd", id="truncated-frame"),
            pytest.param(LIVE_HEADER[:5], "zstd", id="truncated-header"),
            pytest.param(MAGIC[:3], "zstd", id="truncated-magic"),
            pytest.param(gzip_member(DOCUMENT), "content_type", id="gzip-magic"),
            pytest.param(DOCUMENT, "content_type", id="plain-xml"),
        ],
    )
    @pytest.mark.parametrize("chunk", [None, 1])
    def test_invalid_frame_fails_with_its_category(
        self, compressed: bytes, category: str, chunk: int | None
    ) -> None:
        assert _stream_failure(
            _identity(compressed, DOCUMENT), compressed, chunk=chunk
        ) == (category)

    def test_empty_chunk_after_the_frame_is_accepted(self) -> None:
        frame = zstd_frame(DOCUMENT)
        stream = ArtifactStream(_identity(frame, DOCUMENT), _Collect())
        stream.feed(frame)
        stream.feed(b"")

        assert stream.close() == DOCUMENT

    def test_data_after_the_frame_in_a_later_chunk_is_zstd(self) -> None:
        frame = zstd_frame(DOCUMENT)
        stream = ArtifactStream(_identity(frame + b"\x00", DOCUMENT), _Collect())
        stream.feed(frame)

        with pytest.raises(RepositoryDataError) as caught:
            stream.feed(b"\x00")

        assert caught.value.category == "zstd"

    @pytest.mark.parametrize(
        ("descriptor", "content_size", "category"),
        [
            pytest.param(0xA0, ZSTD_MAX_WINDOW_BYTES + 1, "resource_limit", id="over"),
            pytest.param(0xA0, ZSTD_MAX_WINDOW_BYTES, "zstd", id="at-limit"),
        ],
    )
    def test_window_of_a_single_segment_frame_is_its_content_size(
        self, descriptor: int, content_size: int, category: str
    ) -> None:
        # At the limit the header passes; the garbage blocks then fail.
        compressed = (
            MAGIC
            + bytes([descriptor])
            + content_size.to_bytes(4, "little")
            + b"\xff" * 64
        )
        identity = _identity(compressed, DOCUMENT, open_size=content_size)

        assert _stream_failure(identity, compressed) == category

    def test_window_over_limit_fails_before_any_decompression(self) -> None:
        sink = _Collect()
        compressed = _content_size_header(0x89, len(DOCUMENT)) + _blocks(
            zstd_frame(DOCUMENT)
        )
        stream = ArtifactStream(_identity(compressed, DOCUMENT), sink)

        with pytest.raises(RepositoryDataError) as caught:
            stream.feed(compressed)

        assert caught.value.category == "resource_limit"
        assert sink.steps == []

    def test_compressed_checksum_mismatch_is_checksum(self) -> None:
        frame = zstd_frame(DOCUMENT)
        wrong = dataclasses.replace(
            _identity(frame, DOCUMENT), checksum=hashlib.sha512(b"x").hexdigest()
        )

        assert _stream_failure(wrong, frame) == "checksum"

    def test_gzip_location_with_another_suffix_is_read_as_gzip(self) -> None:
        member = gzip_member(DOCUMENT)
        identity = _identity(member, DOCUMENT, location="repodata/updateinfo.xml")

        frame = zstd_frame(DOCUMENT)
        zstd_bytes = _identity(frame, DOCUMENT, location="repodata/updateinfo.xml")

        assert _stream(identity, member) == DOCUMENT
        assert _stream_failure(zstd_bytes, frame) == "content_type"


# ---------------------------------------------------------------------------
# Updateinfo through the download boundary
# ---------------------------------------------------------------------------


class TestUpdateinfoBoundary:
    async def test_live_shaped_zstd_repository_matches_with_zstd_accept(
        self,
    ) -> None:
        item = zstd_artifact(DOCUMENT)
        server = _server(item)

        _assert_matched(await _observe(server))

        requests = _artifact_requests(server, item)
        assert [request.url.host for request in requests] == [
            "download.example.test",
            REDIRECT_HOST,
        ]
        assert [request.headers["accept"] for request in requests] == [
            ZSTD_ACCEPT,
            ZSTD_ACCEPT,
        ]
        assert all(r.headers["accept-encoding"] == "identity" for r in requests)

    async def test_gzip_artifact_keeps_the_gzip_accept(self) -> None:
        item = artifact(DOCUMENT)
        server = _server(item)

        _assert_matched(await _observe(server))

        assert [r.headers["accept"] for r in _artifact_requests(server, item)] == [
            GZIP_ACCEPT,
            GZIP_ACCEPT,
        ]

    @pytest.mark.parametrize("checksum_type", ["sha512", "sha256", "sha"])
    async def test_zstd_artifact_with_each_checksum_algorithm_matches(
        self, checksum_type: str
    ) -> None:
        _assert_matched(
            await _observe(
                _server(zstd_artifact(DOCUMENT, checksum_type=checksum_type))
            )
        )

    async def test_gzip_artifact_with_sha512_matches(self) -> None:
        _assert_matched(
            await _observe(_server(artifact(DOCUMENT, checksum_type="sha512")))
        )

    @pytest.mark.parametrize(
        "content_type",
        [
            "application/zstd",
            'application/x-download;name="abc-updateinfo.xml.zst"',
            "text/xml",
            "Application/ZSTD",
        ],
    )
    async def test_zstd_media_types_are_accepted_served_directly(
        self, content_type: str
    ) -> None:
        item = zstd_artifact(DOCUMENT)
        server = _server(item, direct=True)
        server.script(
            server.artifact_url(REPO, item),
            lambda _: unread_response(
                200, [("Content-Type", content_type)], item.compressed
            ),
        )

        _assert_matched(await _observe(server))
        assert REDIRECT_HOST not in [r.url.host for r in server.requests]

    @pytest.mark.parametrize(
        ("compression", "content_type"),
        [
            pytest.param("zstd", "application/x-gzip", id="zstd-as-gzip"),
            pytest.param("zstd", "application/gzip", id="zstd-as-gzip-plain"),
            pytest.param("zstd", "application/octet-stream", id="zstd-as-octet"),
            pytest.param("zstd", "application/xml", id="zstd-as-xml"),
            pytest.param("gzip", "application/zstd", id="gzip-as-zstd"),
            pytest.param("gzip", "application/x-download", id="gzip-as-download"),
            pytest.param("gzip", "text/xml", id="gzip-as-text-xml"),
        ],
    )
    async def test_media_type_of_the_other_row_is_content_type(
        self, compression: str, content_type: str
    ) -> None:
        item = zstd_artifact(DOCUMENT) if compression == "zstd" else artifact(DOCUMENT)
        server = _server(item)
        _serve(server, item, content_type)

        _assert_failed(await _observe(server), "content_type")

    async def test_gzip_bytes_at_a_zstd_location_are_content_type(self) -> None:
        item = zstd_artifact(DOCUMENT, compressed=gzip_member(DOCUMENT))

        _assert_failed(await _observe(_server(item)), "content_type")

    async def test_zstd_bytes_at_a_gzip_location_are_content_type(self) -> None:
        frame = zstd_frame(DOCUMENT)
        item = Artifact(
            compressed=frame,
            open_bytes=DOCUMENT,
            location="repodata/abc-updateinfo.xml.gz",
        )
        server = _server(item)
        _serve(server, item, "application/x-gzip")

        _assert_failed(await _observe(server), "content_type")

    @pytest.mark.parametrize(
        "location",
        [
            "repodata/abc-updateinfo.xml",
            "repodata/abc-updateinfo.xml.xz",
            "repodata/abc-updateinfo.xml.ZST",
        ],
    )
    async def test_location_with_another_suffix_is_read_as_gzip(
        self, location: str
    ) -> None:
        item = artifact(DOCUMENT, location=location)
        server = _server(item)

        _assert_matched(await _observe(server))
        assert [r.headers["accept"] for r in _artifact_requests(server, item)] == [
            GZIP_ACCEPT,
            GZIP_ACCEPT,
        ]

    @pytest.mark.parametrize(
        ("compressed", "category"),
        [
            pytest.param(
                zstd_frame(DOCUMENT) + zstd_frame(DOCUMENT), "zstd", id="second-frame"
            ),
            pytest.param(zstd_frame(DOCUMENT) + SKIPPABLE, "zstd", id="skippable"),
            pytest.param(zstd_frame(DOCUMENT)[:-3], "zstd", id="truncated"),
            pytest.param(
                MAGIC + b"\x01\x60\x07" + _blocks(zstd_frame(DOCUMENT)),
                "zstd",
                id="dictionary-id",
            ),
            pytest.param(
                _content_size_header(0x89, len(DOCUMENT))
                + _blocks(zstd_frame(DOCUMENT)),
                "resource_limit",
                id="window-over-limit",
            ),
            pytest.param(
                _content_size_header(0x60, len(DOCUMENT) + 1)
                + _blocks(zstd_frame(DOCUMENT)),
                "size",
                id="content-size-differs",
            ),
        ],
    )
    async def test_invalid_frame_fails_the_repository(
        self, compressed: bytes, category: RepositoryFailureCategory
    ) -> None:
        item = zstd_artifact(DOCUMENT, compressed=compressed)

        _assert_failed(await _observe(_server(item)), category)

    async def test_frame_streamed_byte_by_byte_without_content_length_matches(
        self,
    ) -> None:
        item = zstd_artifact(DOCUMENT)
        server = _server(item)
        server.script(
            _dist_url(server, item),
            lambda _: streamed_response(
                StreamedBody(_chunks(item.compressed, 1)),
                content_type="application/zstd",
            ),
        )

        _assert_matched(await _observe(server))


# ---------------------------------------------------------------------------
# Primary of a Product repository (parse_repomd with "primary")
# ---------------------------------------------------------------------------

_PRIMARY: Final = primary_document(
    binary_entry("example", "example-1.0-160000.1.1.src.rpm"),
    binary_entry("example-kmp", "kernel-default-6.12.0-160000.1.1.nosrc.rpm"),
)
_PRIMARY_SOURCES: Final = frozenset(
    {"example-1.0-160000.1.1.src.rpm", "kernel-default-6.12.0-160000.1.1.nosrc.rpm"}
)


def _pool_root() -> str:
    return f"{TEST_BASE_URL}{pool_path(POOL).removeprefix('/ibs')}"


def _primary_server(item: Artifact) -> DownloadServer:
    """A Product repository whose `repomd.xml` declares only `item` as its
    `primary`, served directly with the live media type of its row."""
    server = DownloadServer()
    root = f"https://download.example.test{pool_path(POOL)}"
    server.script(
        f"{root}/repodata/repomd.xml",
        lambda _: xml_response(pool_repomd(primary_data(item))),
    )
    server.script(f"{root}/{item.href}", lambda _: artifact_response(item))
    return server


async def _read_primary(server: DownloadServer) -> frozenset[str]:
    async with server.client() as client:
        http = RepositoryHTTP(client, RequestSpacer())
        content = await http.fetch_repomd(_pool_root())
        assert content is not None
        identity = parse_repomd(content, "primary")
        assert identity is not None
        return await http.fetch_artifact(
            _pool_root(),
            identity,
            PrimaryParser(),
            max_compressed=max_compressed_bytes("primary"),
        )


class TestPrimary:
    async def test_zstd_primary_yields_its_source_rpms(self) -> None:
        item = zstd_artifact(_PRIMARY, data_type="primary")

        assert await _read_primary(_primary_server(item)) == _PRIMARY_SOURCES

    async def test_gzip_primary_with_sha512_yields_its_source_rpms(self) -> None:
        item = Artifact(
            compressed=gzip_member(_PRIMARY),
            open_bytes=_PRIMARY,
            checksum_type="sha512",
            location="repodata/abc-primary.xml.gz",
        )

        assert await _read_primary(_primary_server(item)) == _PRIMARY_SOURCES

    def test_parse_repomd_primary_entry_uses_the_primary_limits(self) -> None:
        item = zstd_artifact(_PRIMARY, data_type="primary")
        at_limit = primary_data(
            item,
            overrides={
                "size": f"<size>{PRIMARY_MAX_COMPRESSED_BYTES}</size>",
                "open-size": f"<open-size>{PRIMARY_MAX_OPEN_BYTES}</open-size>",
            },
        )
        over = primary_data(
            item,
            overrides={
                "size": f"<size>{PRIMARY_MAX_COMPRESSED_BYTES}</size>",
                "open-size": f"<open-size>{PRIMARY_MAX_OPEN_BYTES + 1}</open-size>",
            },
        )

        identity = parse_repomd(pool_repomd(at_limit), "primary")

        assert identity is not None
        assert identity.open_size == PRIMARY_MAX_OPEN_BYTES
        assert identity.location == item.href
        with pytest.raises(RepositoryDataError) as caught:
            parse_repomd(pool_repomd(over), "primary")
        assert caught.value.category == "resource_limit"

    def test_parse_repomd_updateinfo_entry_keeps_the_updateinfo_limits(self) -> None:
        item = zstd_artifact(DOCUMENT)
        over = updateinfo_data(
            item,
            overrides={
                "size": f"<size>{UPDATEINFO_MAX_COMPRESSED_BYTES}</size>",
                "open-size": f"<open-size>{UPDATEINFO_MAX_OPEN_BYTES + 1}</open-size>",
            },
        )

        with pytest.raises(RepositoryDataError) as caught:
            parse_repomd(repomd_document(over), "updateinfo")
        assert caught.value.category == "resource_limit"

    def test_parse_repomd_without_the_data_type_returns_none(self) -> None:
        assert parse_repomd(pool_repomd(), "primary") is None
        assert parse_repomd(repomd_document(), "updateinfo") is None

    def test_parse_repomd_two_entries_of_the_data_type_is_xml_structure(self) -> None:
        item = zstd_artifact(_PRIMARY, data_type="primary")
        document = pool_repomd(primary_data(item), primary_data(item))

        with pytest.raises(RepositoryDataError) as caught:
            parse_repomd(document, "primary")
        assert caught.value.category == "xml_structure"
