"""Pool repository fixtures, synthetic documents, and a fake pool server.

The pool files under `backend/tests/fixtures/ibs_download/` were captured
anonymously and read-only from the default `IBS_DOWNLOAD_BASE_URL`
(`https://download.suse.de/ibs`) on 2026-12-16 (docs/conventions.md,
External Integration Contract Verification;
docs/features/packages/ibs-product-release-detection.md, Product GA
Evidence; docs/features/integrations/product-repository-downloads.md,
External Contract Verification Status). Provenance is in the
`pools` section of `responses.json`:

- `repomd_pool_gzip.xml`, `repomd_pool_zstd.xml`, and
  `repomd_pool_legacy_sha1.xml` are complete `repodata/repomd.xml`
  documents stored as served for the pools
  `SUSE:Products:SLE-Module-Basesystem:15-SP7:x86_64` (gzip primary,
  `sha256`), `SUSE:Products:SL-Micro:6.1:x86_64` (zstd primary, `sha512`),
  and `SUSE:Products:SLE-SERVER:11-SP4:x86_64` (gzip primary, `sha`). They
  contain repository metadata only; no personal identifier was present.
- `primary_pool.xml` is a reduced excerpt of the decompressed Basesystem
  15-SP7 x86_64 primary: the XML declaration and root start tag as served
  (its `packages` attribute set to the kept count) and 16 complete package
  entries, with every `packager`, `url`, `rpm:buildhost`, and e-mail
  address replaced with fictional values. It does not match the checksums
  of the repomd fixture.
- `responses.json` (`pools`) also records an absent pool (HTTP 404), the
  same-path HTTP 302 of the primary artifacts to `dist.suse.de`, and the
  verification that the complete downloaded bytes matched the repomd
  sizes and checksums.

`PoolServer` is an `httpx.MockTransport` handler serving fictional pools
under `TEST_BASE_URL` with live-shaped responses, like `DownloadServer`
for update repositories.

Consumers: `tests/test_services/test_packages/test_ibs_pool_contract.py`,
`test_ibs_primary.py`, `test_ibs_product_pool.py`, and the pool tests of
`test_ibs_repodata.py`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final
from xml.sax.saxutils import escape

import httpx

from tests.support.ibs_download import (
    FIXTURE_DIR,
    REDIRECT_HOST,
    REPOMD_NAMESPACE,
    Artifact,
    Responder,
    gzip_member,
    gzip_response,
    redirect_response,
    unread_response,
    xml_response,
)

POOL_REPOMD_FIXTURES: Final = ("gzip", "zstd", "legacy_sha1")
POOL_REPOMD_GZIP: Final = ("gzip", "legacy_sha1")

COMMON_NAMESPACE: Final = "http://linux.duke.edu/metadata/common"
RPM_NAMESPACE: Final = "http://linux.duke.edu/metadata/rpm"

LIBVPX_SOURCE_RPM: Final = "libvpx-1.11.0-150400.3.7.1.src.rpm"


def load_pool_repomd_fixture(name: str) -> bytes:
    return (FIXTURE_DIR / f"repomd_pool_{name}.xml").read_bytes()


def load_primary_fixture() -> bytes:
    return (FIXTURE_DIR / "primary_pool.xml").read_bytes()


# --- Synthetic primary documents ---------------------------------------------


def binary_entry(
    name: str,
    sourcerpm: str | None = None,
    *,
    arch: str = "x86_64",
    format_extra: str = "",
    extra: str = "",
) -> str:
    """One binary `package` entry in the live shape.

    `sourcerpm` defaults to `{name}-1.0-150700.1.1.src.rpm`; `format_extra`
    is appended inside `format`, `extra` inside `package`.
    """
    if sourcerpm is None:
        sourcerpm = f"{name}-1.0-150700.1.1.src.rpm"
    return (
        '<package type="rpm">'
        f"<name>{escape(name)}</name><arch>{escape(arch)}</arch>"
        '<version epoch="0" ver="1.0" rel="150700.1.1"/>'
        "<summary>Fictional summary</summary>"
        "<packager>https://packager.example.test/</packager>"
        f'<location href="{escape(arch)}/{escape(name)}.rpm"/>'
        "<format><rpm:license>MIT</rpm:license>"
        f"<rpm:sourcerpm>{escape(sourcerpm)}</rpm:sourcerpm>"
        '<rpm:header-range start="1" end="2"/>'
        f"{format_extra}</format>{extra}</package>"
    )


def source_entry(name: str, *, arch: str = "src", body: str = "") -> str:
    """One source `package` entry; `body` replaces its content after
    `arch` (for example a missing or malformed `format`)."""
    return (
        f'<package type="rpm"><name>{escape(name)}</name>'
        f"<arch>{escape(arch)}</arch>{body}</package>"
    )


def primary_document(
    *entries: str,
    root: str = "metadata",
    namespace: str = COMMON_NAMESPACE,
    count: int | None = None,
) -> bytes:
    """A `primary.xml` document with the live root and the given entries."""
    packages = len(entries) if count is None else count
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<{root} xmlns="{namespace}" xmlns:rpm="{RPM_NAMESPACE}"'
        f' packages="{packages}">\n{"".join(entries)}</{root}>\n'
    ).encode()


def pool_artifact(open_bytes: bytes, **kwargs: object) -> Artifact:
    """A gzip primary artifact at `repodata/{sha256}-primary.xml.gz`."""
    compressed = gzip_member(open_bytes)
    location = kwargs.pop("location", None)
    if location is None:
        digest = hashlib.sha256(compressed).hexdigest()
        location = f"repodata/{digest}-primary.xml.gz"
    return Artifact(
        compressed=compressed,
        open_bytes=open_bytes,
        location=str(location),
        **kwargs,  # type: ignore[arg-type]
    )


def primary_data(
    item: Artifact,
    *,
    overrides: dict[str, str] | None = None,
    omit: Iterable[str] = (),
) -> str:
    """The `data type="primary"` element declaring `item`, in the live
    child order; `overrides` replaces a child's markup, `omit` drops it."""
    children = {
        "location": f'<location href="{item.href}"/>',
        "checksum": f'<checksum type="{item.checksum_type}">{item.checksum}</checksum>',
        "timestamp": f"<timestamp>{item.timestamp}</timestamp>",
        "size": f"<size>{len(item.compressed)}</size>",
        "open-size": f"<open-size>{len(item.open_bytes)}</open-size>",
        "open-checksum": (
            f'<open-checksum type="{item.checksum_type}">{item.open_checksum}'
            "</open-checksum>"
        ),
    }
    children.update(overrides or {})
    omitted = set(omit)
    rendered = "".join(
        markup for name, markup in children.items() if name not in omitted
    )
    return f'<data type="primary">{rendered}</data>'


ZSTD_PRIMARY_DATA: Final = (
    '<data type="primary"><checksum type="sha512">' + "c" * 128 + "</checksum>"
    '<open-checksum type="sha512">' + "d" * 128 + "</open-checksum>"
    '<location href="repodata/' + "c" * 128 + '-primary.xml.zst"/>'
    "<timestamp>1796650424</timestamp><size>5018161</size>"
    "<open-size>250997666</open-size></data>"
)
"""A live-shaped zstd `primary` entry (SL Micro 6.1 pools)."""

_FILELISTS_DATA: Final = (
    '<data type="filelists"><location href="repodata/filelists.xml.gz"/>'
    '<checksum type="sha256">' + "e" * 64 + "</checksum>"
    "<timestamp>1746790405</timestamp><size>10</size><open-size>20</open-size>"
    '<open-checksum type="sha256">' + "f" * 64 + "</open-checksum></data>"
)


def pool_repomd(*data: str, namespace: str = REPOMD_NAMESPACE) -> bytes:
    """A pool `repomd.xml` with the live header, the given `data` entries,
    and an unrelated `filelists` entry."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<repomd xmlns="{namespace}" xmlns:rpm="{RPM_NAMESPACE}">'
        "<revision>1746790405</revision>"
        "<tags><content>pool</content>"
        "<repo>obsproduct://build.example.test/Example/1/x86_64</repo></tags>"
        f"{''.join(data)}{_FILELISTS_DATA}</repomd>\n"
    ).encode()


# --- Fake server ---------------------------------------------------------------


def pool_path(pool: str) -> str:
    """The URL path of a pool root under `TEST_BASE_URL`."""
    return "/ibs/" + "/".join(pool.split(":")) + "/product"


@dataclass
class PoolServer:
    """`httpx.MockTransport` handler for fictional pool repositories.

    `pools` maps a pool name to its primary artifact (`None` serves a
    repomd with the live-shaped zstd entry); unregistered pools return 404.
    `scripted` maps an exact URL to responses consumed in order (the last
    one repeats) and takes precedence. `direct` names pools whose artifact
    is served without redirect.
    """

    pools: dict[str, Artifact | None] = field(default_factory=dict)
    scripted: dict[str, list[Responder]] = field(default_factory=dict)
    direct: set[str] = field(default_factory=set)
    requests: list[httpx.Request] = field(default_factory=list)

    def add(self, pool: str, item: Artifact | None, *, direct: bool = False) -> None:
        self.pools[pool] = item
        if direct:
            self.direct.add(pool)

    def repomd_url(self, pool: str, *, host: str = "download.example.test") -> str:
        return f"https://{host}{pool_path(pool)}/repodata/repomd.xml"

    def artifact_url(
        self, pool: str, item: Artifact, *, host: str = "download.example.test"
    ) -> str:
        return f"https://{host}{pool_path(pool)}/{item.href}"

    def script(self, url: str, *responses: Responder) -> None:
        self.scripted[url] = list(responses)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport())

    def requests_to(self, url: str) -> list[httpx.Request]:
        return [request for request in self.requests if str(request.url) == url]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queue = self.scripted.get(str(request.url))
        if queue:
            responder = queue.pop(0) if len(queue) > 1 else queue[0]
            return responder(request) if callable(responder) else responder
        return self._default(request)

    def _default(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        for pool, item in self.pools.items():
            root = pool_path(pool)
            if (
                path == f"{root}/repodata/repomd.xml"
                and request.url.host != REDIRECT_HOST
            ):
                data = primary_data(item) if item is not None else ZSTD_PRIMARY_DATA
                return xml_response(pool_repomd(data))
            if item is not None and path == f"{root}/{item.href}":
                if request.url.host == REDIRECT_HOST or pool in self.direct:
                    return gzip_response(item.compressed)
                return redirect_response(
                    f"https://{REDIRECT_HOST}{request.url.raw_path.decode()}"
                )
        return unread_response(
            404, [("Content-Type", "text/html; charset=utf-8")], b"<html/>"
        )
