"""Shared documents, a fake Product repository server, and substitutes for
the Git Product release detector tests
(backend/app/services/packages/git_product_release.py,
git_product_repositories.py, git_product_release_evidence.py, and
detect_git_product_releases.py).

- `ProductServer` is an `httpx.MockTransport` handler serving fictional
  Product repositories under `TEST_BASE_URL` with the live shapes of
  2026-12-29 (docs/features/integrations/product-repository-downloads.md,
  External Contract Verification Status): `repomd.xml` as
  `application/xml;name="repomd.xml"` with `primary` and `updateinfo`
  entries, artifacts as zstd with `sha512` checksums behind one same-path
  302 to `dist.suse.de`, served as `application/zstd`. A `SUSE:Products:`
  name has its root at `/product`, a `SUSE:Updates:` name at `/update`.
  Package files (`add_package()`, `ship()`) answer the live shape of
  2026-12-31: a same-path 302 to `dist.suse.de`, then HTTP 206 as
  `application/x-rpm` for the requested range. Tests register
  repositories, script exact responses per URL, and inspect `requests`.
- `security()`, `recommended()`, `updates()`, `build()`, and `ships()`
  build the advisories, the `updateinfo` documents, the source RPM file
  names, and the `primary` documents of a scenario; `ProductServer.ship()`
  a `primary` whose builds have package headers with the changelog
  entries of `fixes()` (`tests/support/rpm_headers.py`).
- `install_units()` replaces the boundary's `async_session_factory`;
  `selected()` loads the candidates of the given occurrences only (the
  shared test database may hold other tests' committed rows).

The committed world, the builders, the publication recorder, and the
committed-state probes are shared with the IBS detector tests
(`tests/support/ibs_product_release.py`). All data is fictional: CVE
identifiers `CVE-2099-NNNNNNNN`, packages `example*`, repositories
`SUSE:Products:FLES:*` and `SUSE:Updates:FLES:*`, advisories
`SUSE-FLES-*`.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.services.packages import git_product_release
from app.services.packages.git_product_release import (
    GitProductReleaseCandidate,
    GitProductReleaseOutcome,
    load_git_product_release_candidates,
)
from tests.support.ibs_download import (
    REDIRECT_HOST,
    REPOMD_NAMESPACE,
    Artifact,
    Responder,
    advisory,
    artifact,
    artifact_response,
    binary_package,
    redirect_response,
    source_package,
    unread_response,
    updateinfo_data,
    updateinfo_document,
    xml_response,
    zstd_artifact,
)
from tests.support.ibs_pool import RPM_NAMESPACE, binary_entry, primary_data
from tests.support.ibs_pool import primary_document as _primary_document
from tests.support.ibs_product_release import PRODUCT_RELEASED, Occurrence, UnitSessions
from tests.support.rpm_headers import header_entry, package_header, package_location
from tests.support.ticket_mutations import EventRow

FETCHER: Final = "detect_git_product_releases"

PACKAGE: Final = "example"
OTHER_PACKAGE: Final = "example-libs"
GIT_REFERENCE: Final = "SUSE:FLFO:1.2"
OTHER_GIT_REFERENCE: Final = "SUSE:FLFO:1.0"
IBS_REFERENCE: Final = "SUSE:FLES-15-SP7:Update"

SERVER: Final = "SUSE:Products:FLES:16.0:x86_64"
SERVER_AARCH64: Final = "SUSE:Products:FLES:16.0:aarch64"
SERVER_HISTORICAL: Final = "SUSE:Products:FLES:16.0-Beta:x86_64"
SERVER_UPDATES: Final = "SUSE:Updates:FLES:16.0:x86_64"
MICRO: Final = "SUSE:Products:FLES-Micro:6.2:x86_64"
BCI: Final = "SUSE:Products:FLES-BCI:16.0:x86_64"

ISSUED: Final = 1_717_068_854
"""The fix time of most scenarios (2024-05-30T11:34:14Z)."""

REPOSITORY_FAILED: Final = "git_product_release_repository_failed"
ADVISORIES_IGNORED: Final = "git_product_release_advisories_ignored"
OCCURRENCE_FAILED: Final = "git_product_release_occurrence_failed"
OCCURRENCE_STALE: Final = "git_product_release_occurrence_stale"
RUN_COMPLETED: Final = "git_product_release_run_completed"


# --- Documents ---------------------------------------------------------------


def build(package: str = PACKAGE, release: str = "160000.1.1") -> str:
    """The source RPM file name of `package` 1.0 with `release`."""
    return f"{package}-1.0-{release}.src.rpm"


def _packages(package: str, release: str) -> list[str]:
    return [
        source_package(package, release=release),
        binary_package(f"{package}-tools"),
    ]


def security(
    advisory_id: str,
    *cves: str,
    package: str = PACKAGE,
    release: str = "160000.1.1",
    issued: int = ISSUED,
) -> str:
    """A stable security advisory of `package` naming `cves`; its source
    entry is `build(package, release)`."""
    return advisory(
        advisory_id,
        cves=cves,
        issued=str(issued),
        packages=_packages(package, release),
    )


def recommended(
    advisory_id: str,
    *,
    package: str = PACKAGE,
    release: str = "160000.2.1",
    issued: int = ISSUED + 86_400,
    cves: Iterable[str] = (),
    type_: str = "recommended",
    status: str = "stable",
) -> str:
    """A stable non-security advisory of `package` with a bug reference
    (and the CVE references of `cves`)."""
    references = [
        '<reference href="https://bugzilla.example.test/1" id="1"'
        ' title="Fictional reference title" type="bugzilla"/>',
        *(
            f'<reference href="https://cve.example.test/{cve}" id="{cve}"'
            ' title="Fictional reference title" type="cve"/>'
            for cve in cves
        ),
    ]
    return advisory(
        advisory_id,
        type_=type_,
        status=status,
        issued=str(issued),
        references=references,
        packages=_packages(package, release),
    )


def updates(*advisories: str) -> bytes:
    """An `updateinfo` document of the given advisories."""
    return updateinfo_document(*advisories)


def ships(*source_rpms: str) -> bytes:
    """A `primary` document with one binary entry built from each name."""
    return _primary_document(
        *(
            binary_entry(f"binary-{index}", sourcerpm)
            for index, sourcerpm in enumerate(source_rpms)
        )
    )


# --- Fake server -------------------------------------------------------------


def repository_path(repo_name: str) -> str:
    """The URL path of a Product repository root under `TEST_BASE_URL`."""
    segments = repo_name.split(":")
    suffix = "product" if repo_name.startswith("SUSE:Products:") else "update"
    return "/ibs/" + "/".join(segments) + f"/{suffix}"


@dataclass
class ProductRepository:
    """The served artifacts of one repository; `None` omits the entry."""

    updateinfo: Artifact | None
    primary: Artifact | None


def _repomd(repo: ProductRepository) -> bytes:
    data = []
    if repo.primary is not None:
        data.append(primary_data(repo.primary))
    if repo.updateinfo is not None:
        data.append(updateinfo_data(repo.updateinfo))
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<repomd xmlns="{REPOMD_NAMESPACE}" xmlns:rpm="{RPM_NAMESPACE}">'
        "<revision>1797802144</revision>"
        "<tags><content>pool</content>"
        "<repo>obsproduct://build.example.test/FLES/16.0/x86_64</repo></tags>"
        f"{''.join(data)}</repomd>\n"
    ).encode()


@dataclass
class ProductServer:
    """`httpx.MockTransport` handler for fictional Product repositories.

    `repositories` maps a repository name to its artifacts; unregistered
    repositories return 404. `scripted` maps an exact URL to responses
    consumed in order (the last one repeats); it takes precedence.
    """

    repositories: dict[str, ProductRepository] = field(default_factory=dict)
    scripted: dict[str, list[Responder]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    retired: list[tuple[str, ProductRepository]] = field(default_factory=list)
    packages: dict[str, bytes] = field(default_factory=dict)

    def add_package(self, repo_name: str, location: str, data: bytes) -> None:
        """Serve the package file `data` at `location` below `repo_name`:
        a same-path 302 to `dist.suse.de`, which answers a `Range: bytes=0-N`
        request with HTTP 206 as `application/x-rpm` and the exact
        `Content-Range` (the live shape of 2026-12-31)."""
        self.packages[f"{repository_path(repo_name)}/{location}"] = data

    def package_url(self, repo_name: str, location: str) -> str:
        return f"https://download.example.test{repository_path(repo_name)}/{location}"

    def ship(
        self,
        repo_name: str,
        builds: Mapping[str, Sequence[str] | None],
        *,
        updateinfo: bytes | None = None,
        unlocated: Iterable[str] = (),
    ) -> dict[str, str]:
        """Serve a `primary` of `repo_name` with one header-located binary
        package per build of `builds` (source RPM file name -> changelog
        entries, `None` for a header without `CHANGELOGTEXT`), each served
        by `add_package()`, and one binary package without a header
        location per name of `unlocated`. Returns the location per build."""
        entries = []
        locations = {}
        for source_rpm, changelog in builds.items():
            built = package_header(source_rpm, changelog)
            location = package_location(source_rpm)
            self.add_package(repo_name, location, built.data + b"\x00" * 64)
            entries.append(header_entry(source_rpm, start=built.start, end=built.end))
            locations[source_rpm] = location
        entries.extend(
            binary_entry(f"unlocated-{index}", sourcerpm)
            for index, sourcerpm in enumerate(unlocated)
        )
        self.add(repo_name, primary=_primary_document(*entries), updateinfo=updateinfo)
        return locations

    def header_requests(self, repo_name: str | None = None) -> int:
        """The package header requests below `download.example.test`, of
        `repo_name` or of every repository."""
        prefix = "" if repo_name is None else f"{repository_path(repo_name)}/"
        return sum(
            1
            for request in self.requests
            if request.url.host != REDIRECT_HOST
            and request.url.path in self.packages
            and request.url.path.startswith(prefix)
        )

    def add(
        self,
        repo_name: str,
        *,
        updateinfo: bytes | None = None,
        primary: bytes | None = None,
        gzip: bool = False,
        timestamp: int | None = None,
    ) -> ProductRepository:
        """Serve `repo_name` with the given decompressed documents (zstd
        with `sha512` unless `gzip`); a `None` document has no entry.
        `timestamp`, when given, is the repomd `timestamp` of both entries,
        for captures issued after the default one."""
        stamp: dict[str, Any] = {} if timestamp is None else {"timestamp": timestamp}

        def item(document: bytes | None, data_type: str) -> Artifact | None:
            if document is None:
                return None
            if gzip:
                return artifact(
                    document,
                    location=f"repodata/{data_type}-{uuid.uuid4().hex}.xml.gz",
                    **stamp,
                )
            return zstd_artifact(document, data_type=data_type, **stamp)

        repo = ProductRepository(
            updateinfo=item(updateinfo, "updateinfo"),
            primary=item(primary, "primary"),
        )
        previous = self.repositories.get(repo_name)
        if previous is not None:
            # The artifacts of a replaced snapshot stay served.
            self.retired.append((repo_name, previous))
        self.repositories[repo_name] = repo
        return repo

    def repomd(self, repo_name: str) -> bytes:
        """The `repomd.xml` that `repo_name` currently serves."""
        return _repomd(self.repositories[repo_name])

    def repomd_url(self, repo_name: str) -> str:
        return f"https://download.example.test{repository_path(repo_name)}/repodata/repomd.xml"

    def artifact_url(self, repo_name: str, data_type: str) -> str:
        repo = self.repositories[repo_name]
        item = repo.updateinfo if data_type == "updateinfo" else repo.primary
        assert item is not None
        return f"https://download.example.test{repository_path(repo_name)}/{item.href}"

    def script(self, url: str, *responses: Responder) -> None:
        self.scripted[url] = list(responses)

    def fail(self, repo_name: str, status: int = 500) -> None:
        """Make the `repomd.xml` of `repo_name` answer `status`."""
        self.script(
            self.repomd_url(repo_name),
            lambda _: xml_response(b"<html/>", status=status, content_type="text/html"),
        )

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    def requested(self, repo_name: str, data_type: str | None = None) -> int:
        """The requests to the repository below `download.example.test`:
        every request, or those of the artifact of `data_type`."""
        root = repository_path(repo_name)
        paths = [
            request.url.path
            for request in self.requests
            if request.url.host != REDIRECT_HOST
            and request.url.path.startswith(f"{root}/")
        ]
        if data_type is None:
            return len(paths)
        return sum(1 for path in paths if path.endswith(f"-{data_type}.xml.zst"))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queue = self.scripted.get(str(request.url))
        if queue:
            responder = queue.pop(0) if len(queue) > 1 else queue[0]
            return responder(request) if callable(responder) else responder
        path = request.url.path
        for repo_name, repo in self.repositories.items():
            root = repository_path(repo_name)
            if (
                path == f"{root}/repodata/repomd.xml"
                and request.url.host != REDIRECT_HOST
            ):
                return xml_response(_repomd(repo))
        for repo_name, repo in [*self.repositories.items(), *self.retired]:
            root = repository_path(repo_name)
            for item in (repo.updateinfo, repo.primary):
                if item is not None and path == f"{root}/{item.href}":
                    if request.url.host == REDIRECT_HOST:
                        return artifact_response(item)
                    return redirect_response(
                        f"https://{REDIRECT_HOST}{request.url.raw_path.decode()}"
                    )
        package = self.packages.get(path)
        if package is not None:
            return _package_response(request, package)
        return unread_response(
            404, [("Content-Type", "text/html; charset=utf-8")], b"<html/>"
        )


_RANGE: Final = re.compile(r"bytes=0-(0|[1-9][0-9]*)")


def _package_response(request: httpx.Request, package: bytes) -> httpx.Response:
    """The live responses of a package file: a same-path 302 below the
    front door, then HTTP 206 for the requested range from `dist.suse.de`
    (HTTP 200 with the whole file without a valid `Range`)."""
    if request.url.host != REDIRECT_HOST:
        return unread_response(
            302,
            [
                ("Location", f"https://{REDIRECT_HOST}{request.url.raw_path.decode()}"),
                ("Content-Type", "application/x-rpm"),
            ],
            b"",
        )
    match = _RANGE.fullmatch(request.headers.get("range", ""))
    if match is None:
        return unread_response(200, [("Content-Type", "application/x-rpm")], package)
    last = min(int(match[1]), len(package) - 1)
    return unread_response(
        206,
        [
            ("Content-Type", "application/x-rpm"),
            ("Content-Range", f"bytes 0-{last}/{len(package)}"),
        ],
        package[: last + 1],
    )


def fixes(*cves: str) -> list[str]:
    """Changelog entries naming each of `cves`, after an entry naming
    none."""
    return [
        "- Update to 1.0.",
        *(f"- Fix {cve} (bsc#1000001)." for cve in cves),
    ]


# --- Boundary invocation -----------------------------------------------------


def install_units(
    monkeypatch: pytest.MonkeyPatch, factory: async_sessionmaker[AsyncSession]
) -> UnitSessions:
    sessions = UnitSessions(factory)
    monkeypatch.setattr(git_product_release, "async_session_factory", sessions)
    return sessions


async def selected(
    db: AsyncSession, *occurrences: Occurrence, ticket_id: uuid.UUID | None = None
) -> list[GitProductReleaseCandidate]:
    """The selection limited to the given occurrences, in ID order."""
    ids = {occurrence.id for occurrence in occurrences}
    return [
        candidate
        for candidate in await load_git_product_release_candidates(
            db, ticket_id=ticket_id
        )
        if candidate.occurrence_id in ids
    ]


@dataclass
class Outcomes:
    """The per-outcome hook: records each outcome and, when `events` is
    set, appends `"hook:<kind>"` to it."""

    received: list[GitProductReleaseOutcome] = field(default_factory=list)
    events: list[str] | None = None

    def __call__(self, outcome: GitProductReleaseOutcome) -> None:
        self.received.append(outcome)
        if self.events is not None:
            self.events.append(f"hook:{outcome.kind}")

    @property
    def kinds(self) -> list[tuple[uuid.UUID, str]]:
        """`(occurrence ID, kind)` of each received outcome, in order."""
        return [(outcome.occurrence_id, outcome.kind) for outcome in self.received]


def released_event(
    occurrence: Occurrence, advisory_id: str, new_value: str | None
) -> EventRow:
    """The one system `product_released` event of `occurrence`: `advisory`
    evidence with `new_value`, or `shipped_build` evidence without one."""
    evidence = "advisory" if new_value is not None else "shipped_build"
    return EventRow(
        PRODUCT_RELEASED,
        None,
        None,
        new_value,
        None,
        {
            "track": occurrence.reference,
            "package": occurrence.package_name,
            "product_name": occurrence.product_name,
            "product_cpe": occurrence.product_cpe,
            "evidence": evidence,
            "advisory_id": advisory_id,
        },
    )


def changelog_event(occurrence: Occurrence, repository: str) -> EventRow:
    """The one system `product_released` event of `occurrence` with
    `shipped_changelog` evidence: no `new_value`, the deciding repository
    as context."""
    return EventRow(
        PRODUCT_RELEASED,
        None,
        None,
        None,
        None,
        {
            "track": occurrence.reference,
            "package": occurrence.package_name,
            "product_name": occurrence.product_name,
            "product_cpe": occurrence.product_cpe,
            "evidence": "shipped_changelog",
            "repository": repository,
        },
    )


def occurrence_failed(
    occurrence: Occurrence, repository: str | None, reason_category: str
) -> dict[str, Any]:
    return {
        "event": OCCURRENCE_FAILED,
        "log_level": "warning",
        "ticket_package_product_id": str(occurrence.id),
        "ticket_id": str(occurrence.ticket_id),
        "fetcher_name": FETCHER,
        "repository": repository,
        "reason_category": reason_category,
    }


def occurrence_stale(occurrence: Occurrence, reason_category: str) -> dict[str, Any]:
    return {
        "event": OCCURRENCE_STALE,
        "log_level": "warning",
        "ticket_package_product_id": str(occurrence.id),
        "ticket_id": str(occurrence.ticket_id),
        "reason_category": reason_category,
    }


def repository_failed(
    repository: str,
    data_type: str,
    affected: int,
    reason_category: str,
    http_status: int | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "event": REPOSITORY_FAILED,
        "log_level": "warning",
        "repository": repository,
        "data_type": data_type,
        "affected_occurrence_count": affected,
        "reason_category": reason_category,
    }
    if http_status is not None:
        entry["http_status"] = http_status
    return entry


def run_completed(
    selected: int = 0, updated: int = 0, no_op: int = 0, failed: int = 0
) -> dict[str, Any]:
    return {
        "event": RUN_COMPLETED,
        "log_level": "info",
        "selected": selected,
        "updated": updated,
        "no_op": no_op,
        "failed": failed,
    }
