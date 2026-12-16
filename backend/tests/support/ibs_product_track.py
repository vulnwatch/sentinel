"""Scripted IBS API of the Product track and GA evidence, and its builders.

For the IBS stage of `detect_ibs_product_releases`
(backend/app/services/packages/ibs_product_track_evidence.py and the
orchestration in ibs_product_release.py):

- `install_product_ibs()` puts an `IBSServer` with the live authentication
  behavior behind every `IBSClient` the test creates (the network
  transport replaced, retry backoff sleeps recorded) and configures the
  fictional account and key in the settings, so the boundary's own
  `IBSClient()` is served. With `configured=False` the credentials stay
  empty.
- `ProductIBS` scripts the operations of IBS Operations per project,
  package, revision, and request number: source info entries (a valid
  linked entry, an inherited one with an `originproject`, a self-contained
  one, or an error-bearing one), issue sets per source checksum, unpaged
  histories, release request collections, point details, project metadata,
  and the build results of release packages (Build Result Source Packages:
  a request that names a package without scripted build results answers
  HTTP 404 for the whole request, as IBS does); `track()` scripts a
  complete track source and `ga()` Codestream GA Evidence. An issue set
  that was not scripted is a valid empty one; every other unscripted
  operation answers HTTP 404. `served` records every authenticated request
  in order, and `events`, when set, receives `"ibs:<kind>"` per request.
- `record_ibs_clients()` replaces the boundary's `IBSClient` by a subclass
  that records each instance and each completed `aclose()`.

The request documents reuse the point-detail builders of
`tests/support/ibs_request_reconciliation.py`. All data is fictional:
CVE identifiers `CVE-2099-*`, packages `example*`, release requests from
`REQUEST_BASE`, incidents from `INCIDENT_BASE`, and fictional checksums.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final, Literal
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import SecretStr

from app.config import settings
from app.core.enums import IBSRequestState
from app.services import http_client
from app.services.ibs_client import IBSClient
from app.services.packages import ibs_product_release
from tests.support.ibs_api import (
    TEST_API_URL,
    IBSServer,
    Responder,
    status_response,
    xml_response,
)
from tests.support.ibs_keys import fictional_ed25519_key, fictional_settings_value
from tests.support.ibs_product_release import IBS_REFERENCE, PACKAGE, SIBLING_PACKAGE
from tests.support.ibs_request_reconciliation import (
    Action,
    history_document,
    release,
    request_document,
)
from tests.support.ibs_track_release import issue

GA_PROJECT: Final = "SUSE:SLE-15-SP6:GA"
"""The fictional GA project of `IBS_REFERENCE`."""

REQUEST_BASE: Final = 940000
INCIDENT_BASE: Final = 84000


def checksum(label: str) -> str:
    """A fictional 32-hex source checksum derived from `label`."""
    return hashlib.md5(label.encode(), usedforsecurity=False).hexdigest()


CURRENT: Final = checksum("product-track-current")
"""The default current expanded `srcmd5` of a scripted package."""


def when_text(at: datetime) -> str:
    """`at` as an offset-less UTC request timestamp."""
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S")


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def source_entry(
    package: str,
    srcmd5: str = CURRENT,
    *,
    origin_project: str | None = None,
    lsrcmd5: bool = False,
    linked: bool = False,
    error: bool = False,
) -> str:
    """One `sourceinfo` entry in the live shapes: `origin_project` adds an
    `originproject` child, `lsrcmd5` the local link checksum, `linked` one
    `linked` child, and `error` an `error` child without any checksum."""
    attributes = f'package="{package}" rev="4" vrev="1"'
    if not error:
        attributes += f' srcmd5="{srcmd5}" verifymd5="{srcmd5}"'
    if lsrcmd5:
        attributes += f' lsrcmd5="{checksum(f"lsrcmd5-{package}")}"'
    inner = ""
    if error:
        inner += f"<error>404 package '{package}' does not exist</error>"
    if origin_project is not None:
        inner += f"<originproject>{origin_project}</originproject>"
    if linked or origin_project is not None:
        inner += (
            f'<linked project="{origin_project or GA_PROJECT}" package="{package}"/>'
        )
    return f"<sourceinfo {attributes}>{inner}</sourceinfo>"


def issue_set(*cves: str) -> bytes:
    """An issue set from the empty tree with `cves` and one `bnc` issue;
    without CVEs, the live shape without an `issues` element."""
    if not cves:
        return b"<sourcediff><files/></sourcediff>"
    issues = "".join(issue(cve) for cve in cves) + issue(None, tracker="bnc", name="1")
    return f"<sourcediff><files/><issues>{issues}</issues></sourcediff>".encode()


def meta_document(project: str, *links: str, locked: bool = False) -> bytes:
    """Project metadata with `links`, an `enable` in a flag element, and,
    when `locked`, `<lock><enable/></lock>`."""
    body = "".join(f'<link project="{link}"/>' for link in links)
    if locked:
        body += "<lock><enable/></lock>"
    body += "<debuginfo><enable/></debuginfo>"
    return f'<project name="{project}"><title/>{body}</project>'.encode()


@dataclass(frozen=True, slots=True)
class Release:
    """One release request of `package` into `codestream` reaching
    `targets` through its patchinfo, accepted at `accepted_at`.
    `superseded_by` is the successor of a `superseded` `state`."""

    number: int
    accepted_at: datetime
    targets: tuple[str, ...]
    package: str
    codestream: str = IBS_REFERENCE
    incident: int | None = None
    state: IBSRequestState = IBSRequestState.ACCEPTED
    extra: tuple[Action, ...] = ()
    superseded_by: int | None = None

    @property
    def incident_number(self) -> int:
        return self.incident or INCIDENT_BASE + (self.number - REQUEST_BASE)

    @property
    def release_package(self) -> str:
        """The target package `{package}.{incident}` of its matching
        release action: the package whose build it released."""
        return f"{self.package}.{self.incident_number}"

    def actions(self) -> list[Action]:
        incident = self.incident_number
        patchinfo = [
            Action(
                type="maintenance_release",
                source_project=f"SUSE:Maintenance:{incident}",
                source_package="patchinfo",
                target_project=target,
                target_package=f"patchinfo.{incident}",
            )
            for target in (self.codestream, *self.targets)
        ]
        return [
            release(self.package, incident, codestream=self.codestream),
            *patchinfo,
            *self.extra,
        ]

    def document(self) -> bytes:
        return request_document(
            self.number,
            self.state,
            *self.actions(),
            when=when_text(self.accepted_at),
            superseded_by=self.superseded_by,
        )


def release_predicate(codestream: str, package: str) -> str:
    """The `match` predicate of the release request collection search."""
    return (
        "action[@type='maintenance_release' and "
        f"target/@project='{codestream}' and "
        f"starts-with(target/@package,'{package}.')] and "
        "state/@name='accepted'"
    )


def collection_document(
    releases: Sequence[Release], *, matches: int | None = None
) -> bytes:
    """A release request collection whose entries are `releases`;
    `matches` defaults to their number."""
    entries = b"".join(r.document() for r in releases).decode()
    count = len(releases) if matches is None else matches
    return f'<collection matches="{count}">{entries}</collection>'.encode()


def binary_list(package: str, source_rpms: Iterable[str]) -> str:
    """One live-shaped `binarylist` of `package` (a release package or
    `{package}:{flavor}`): build statistics, one binary RPM, and
    `source_rpms`."""
    binaries = [
        "_statistics",
        "example-bin-1.0-150600.1.1.x86_64.rpm",
        *source_rpms,
    ]
    rendered = "".join(
        f'<binary filename="{name}" size="1" mtime="1783577290"/>' for name in binaries
    )
    return f'<binarylist package="{package}">{rendered}</binarylist>'


def build_result_document(project: str, *lists: str) -> bytes:
    """A build result of the `standard` repository of `project` with one
    architecture holding `lists`."""
    return (
        f'<resultlist state="{checksum("build-state")}">'
        f'<result project="{project}" repository="standard" arch="x86_64" '
        f'code="published" state="published">{"".join(lists)}</result>'
        "</resultlist>"
    ).encode()


# ---------------------------------------------------------------------------
# Fake IBS API
# ---------------------------------------------------------------------------

Kind = Literal["source", "diff", "history", "collection", "request", "meta", "build"]


@dataclass(frozen=True, slots=True)
class Served:
    """One authenticated request that reached a responder."""

    kind: Kind
    path: str
    query: tuple[tuple[str, str], ...]

    @property
    def params(self) -> dict[str, str]:
        return dict(self.query)


@dataclass
class ProductIBS:
    """Scripted IBS operations of the track and GA evidence behind `server`."""

    server: IBSServer
    served: list[Served] = field(default_factory=list)
    events: list[str] | None = None
    _sources: dict[str, dict[str, list[str]]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    _source_failures: dict[str, Responder] = field(default_factory=dict)
    _diffs: dict[tuple[str, str, str], Responder] = field(default_factory=dict)
    _collections: dict[str, Responder] = field(default_factory=dict)
    _builds: dict[str, dict[str, tuple[str, ...]]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    _build_responders: dict[tuple[str, tuple[str, ...]], Responder] = field(
        default_factory=dict
    )

    # -- Scripting -----------------------------------------------------------

    def entries(self, project: str, package: str, *entries: str) -> None:
        """Serve raw source-info `entries` for `package` in `project` (none
        for a missing entry, two for a duplicate)."""
        self._sources[project][package] = list(entries)
        self.server.route("GET", f"/source/{project}", self._serve_source)
        self.server.route("POST", f"/source/{project}/{package}", self._serve_diff)

    def source(self, project: str, package: str, srcmd5: str = CURRENT) -> None:
        """A valid linked source-info entry (`lsrcmd5` and `linked`), as a
        package of a codestream has."""
        self.entries(
            project, package, source_entry(package, srcmd5, lsrcmd5=True, linked=True)
        )

    def self_contained(self, project: str, package: str, srcmd5: str = CURRENT) -> None:
        """A valid entry without link context, as a GA package has."""
        self.entries(project, package, source_entry(package, srcmd5))

    def inherited(
        self, project: str, package: str, origin_project: str, srcmd5: str = CURRENT
    ) -> None:
        self.entries(
            project,
            package,
            source_entry(package, srcmd5, origin_project=origin_project, lsrcmd5=True),
        )

    def fail_source(self, project: str, responder: Responder) -> None:
        self._source_failures[project] = responder
        self.server.route("GET", f"/source/{project}", self._serve_source)

    def fail_source_for(self, project: str, package: str, responder: Responder) -> None:
        """Answer with `responder` every source-info request of `project`
        that names `package`."""
        self._source_failures[f"{project}/{package}"] = responder
        self.server.route("GET", f"/source/{project}", self._serve_source)

    def issues(self, project: str, package: str, srcmd5: str, *cves: str) -> None:
        """The issue set of `package` in `project` at `srcmd5`."""
        self.diff(project, package, srcmd5, xml_response(issue_set(*cves)))

    def diff(
        self, project: str, package: str, srcmd5: str, responder: Responder
    ) -> None:
        self._diffs[(project, package, srcmd5)] = responder
        self.server.route("POST", f"/source/{project}/{package}", self._serve_diff)

    def history(
        self,
        project: str,
        package: str,
        entries: Iterable[tuple[int, str, int | None]],
    ) -> None:
        """The unpaged history: `(revision, srcmd5, request number)`."""
        self.history_responder(
            project, package, xml_response(history_document(entries))
        )

    def history_responder(
        self, project: str, package: str, responder: Responder
    ) -> None:
        self.server.route(
            "GET",
            f"/source/{project}/{package}/_history",
            self._recorded("history", responder),
        )

    def collection(
        self,
        package: str,
        releases: Sequence[Release],
        *,
        codestream: str = IBS_REFERENCE,
        matches: int | None = None,
    ) -> None:
        """The release request collection of the track source `(codestream,
        package)`."""
        self.collection_responder(
            package,
            xml_response(collection_document(releases, matches=matches)),
            codestream=codestream,
        )

    def collection_responder(
        self, package: str, responder: Responder, *, codestream: str = IBS_REFERENCE
    ) -> None:
        self._collections[release_predicate(codestream, package)] = responder
        self.server.route("GET", "/search/request", self._serve_collection)

    def request(self, number: int, document: bytes) -> None:
        """The point detail of request `number`."""
        self.request_responder(number, xml_response(document))

    def request_responder(self, number: int, responder: Responder) -> None:
        self.server.route(
            "GET", f"/request/{number}", self._recorded("request", responder)
        )

    def meta(self, project: str, *links: str, locked: bool = False) -> None:
        self.meta_responder(
            project, xml_response(meta_document(project, *links, locked=locked))
        )

    def meta_responder(self, project: str, responder: Responder) -> None:
        self.server.route(
            "GET", f"/source/{project}/_meta", self._recorded("meta", responder)
        )

    def build_results(self, project: str, results: Mapping[str, Iterable[str]]) -> None:
        """The build results of release packages of `project`: each key, a
        release package or one of its `{package}:{flavor}` multibuild
        flavors, lists the given source RPM file names (none: a known
        package without a source RPM). A request that names a release
        package without a key answers HTTP 404."""
        for name, source_rpms in results.items():
            self._builds[project][name] = tuple(source_rpms)
        self.server.route("GET", f"/build/{project}/_result", self._serve_build)

    def build_responder(
        self, project: str, packages: Sequence[str], responder: Responder
    ) -> None:
        """Answer the build-result request of `project` that names exactly
        `packages`, in order, with `responder`."""
        self._build_responders[(project, tuple(packages))] = responder
        self.server.route("GET", f"/build/{project}/_result", self._serve_build)

    def track(
        self,
        package: str,
        builds: Sequence[tuple[Release | None, Sequence[str]]],
        *,
        current: Sequence[str],
        codestream: str = IBS_REFERENCE,
    ) -> list[str]:
        """A complete track source: `package` as a package of `codestream`
        whose current expanded state (`CURRENT`) carries `current`, and whose
        unpaged history has one revision per entry of `builds`, from 1: its
        release request (or none) and the CVEs of its state. The release
        request collection holds every distinct release of `builds`, and the
        metadata of `codestream` has no link (no GA project; call `ga()`
        afterwards for one). Returns the history checksums in revision
        order."""
        self.source(codestream, package)
        self.issues(codestream, package, CURRENT, *current)
        entries: list[tuple[int, str, int | None]] = []
        releases: dict[int, Release] = {}
        for revision, (request, cves) in enumerate(builds, start=1):
            srcmd5 = checksum(f"product-track-{codestream}-{package}-{revision}")
            entries.append(
                (revision, srcmd5, None if request is None else request.number)
            )
            self.issues(codestream, package, srcmd5, *cves)
            if request is not None:
                releases.setdefault(request.number, request)
        self.history(codestream, package, entries)
        self.collection(package, list(releases.values()), codestream=codestream)
        self.meta(codestream)
        return [srcmd5 for _, srcmd5, _ in entries]

    def ga(
        self,
        package: str,
        *cves: str,
        codestream: str = IBS_REFERENCE,
        ga_project: str = GA_PROJECT,
        srcmd5: str | None = None,
    ) -> None:
        """Codestream GA Evidence that holds for `package` and `cves`: the
        codestream links only `ga_project`, which is locked and contains
        `package` itself with `cves`."""
        checksum_value = srcmd5 or checksum(f"ga-{ga_project}-{package}")
        self.meta(codestream, ga_project)
        self.meta(ga_project, "SUSE:SLE-15-SP5:Update", locked=True)
        self.self_contained(ga_project, package, checksum_value)
        self.issues(ga_project, package, checksum_value, *cves)

    # -- Inspection ----------------------------------------------------------

    def of(self, kind: Kind) -> list[Served]:
        return [served for served in self.served if served.kind == kind]

    def diffs(self) -> list[tuple[str, str]]:
        """`(path, rev)` of every served issue set, in order."""
        return [(s.path, s.params["rev"]) for s in self.of("diff")]

    def builds(self) -> list[list[str]]:
        """The `package` values of every served build-result request, in
        order."""
        return [
            [value for key, value in served.query if key == "package"]
            for served in self.of("build")
        ]

    def build_paths(self) -> list[str]:
        """The path of every request attempt to a build-result endpoint that
        reached the server, served or not (an unscripted one answers HTTP
        404)."""
        return [
            request.url.path
            for request in self.server.requests
            if request.url.path.startswith("/build/")
        ]

    # -- Responders ----------------------------------------------------------

    def _record(self, kind: Kind, request: httpx.Request) -> None:
        self.served.append(
            Served(kind, request.url.path, tuple(request.url.params.multi_items()))
        )
        if self.events is not None:
            self.events.append(f"ibs:{kind}")

    def _recorded(self, kind: Kind, responder: Responder) -> Responder:
        def respond(request: httpx.Request) -> httpx.Response:
            self._record(kind, request)
            return responder(request)

        return respond

    def _serve_source(self, request: httpx.Request) -> httpx.Response:
        self._record("source", request)
        project = request.url.path.removeprefix("/source/")
        packages = request.url.params.get_list("package")
        failure = self._source_failures.get(project) or next(
            (
                self._source_failures[f"{project}/{package}"]
                for package in packages
                if f"{project}/{package}" in self._source_failures
            ),
            None,
        )
        if failure is not None:
            return failure(request)
        scripted = self._sources[project]
        body = "".join(
            entry for package in packages for entry in scripted.get(package, [])
        )
        return xml_response(f"<sourceinfolist>{body}</sourceinfolist>".encode())(
            request
        )

    def _serve_collection(self, request: httpx.Request) -> httpx.Response:
        self._record("collection", request)
        responder = self._collections.get(request.url.params["match"])
        if responder is None:
            return not_found()(request)
        return responder(request)

    def _serve_build(self, request: httpx.Request) -> httpx.Response:
        self._record("build", request)
        project = request.url.path.removeprefix("/build/").removesuffix("/_result")
        packages = tuple(request.url.params.get_list("package"))
        responder = self._build_responders.get((project, packages))
        if responder is not None:
            return responder(request)
        scripted = self._builds[project]
        if any(package not in scripted for package in packages):
            return not_found()(request)
        lists = [
            binary_list(name, source_rpms)
            for package in packages
            for name, source_rpms in scripted.items()
            if name == package or name.startswith(f"{package}:")
        ]
        return xml_response(build_result_document(project, *lists))(request)

    def _serve_diff(self, request: httpx.Request) -> httpx.Response:
        self._record("diff", request)
        _, _, project, package = request.url.path.split("/")
        responder = self._diffs.get((project, package, request.url.params["rev"]))
        if responder is None:
            return xml_response(issue_set())(request)
        return responder(request)


def install_product_ibs(
    monkeypatch: pytest.MonkeyPatch, *, configured: bool = True
) -> ProductIBS:
    """The fake IBS API behind every `IBSClient` the test creates, with the
    fictional account and key configured in the settings (empty when not
    `configured`)."""
    server = IBSServer(public_key=fictional_ed25519_key().public_key())
    monkeypatch.setattr(http_client, "asyncio", SimpleNamespace(sleep=AsyncMock()))
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: server.transport())
    monkeypatch.setattr(settings, "ibs_api_url", TEST_API_URL)
    monkeypatch.setattr(settings, "ibs_username", "jdoe" if configured else "")
    monkeypatch.setattr(
        settings,
        "ibs_ssh_private_key",
        SecretStr(fictional_settings_value() if configured else ""),
    )
    return ProductIBS(server)


def not_found() -> Responder:
    return status_response(404, b'<status code="404"/>')


def install_negative_ibs(
    monkeypatch: pytest.MonkeyPatch,
    *,
    codestreams: Iterable[str] = (IBS_REFERENCE,),
    packages: Iterable[str] = (PACKAGE, SIBLING_PACKAGE),
) -> ProductIBS:
    """`install_product_ibs()` where the IBS stage of every occurrence of
    `packages` below `codestreams` completes without evidence: each package
    is a package of its codestream whose current state contains no CVE."""
    fake = install_product_ibs(monkeypatch)
    for codestream in codestreams:
        for package in packages:
            fake.source(codestream, package)
    return fake


@dataclass
class IBSClients:
    """The `IBSClient` instances the boundary created and closed, in order."""

    created: list[IBSClient] = field(default_factory=list)
    closed: list[IBSClient] = field(default_factory=list)


def record_ibs_clients(monkeypatch: pytest.MonkeyPatch) -> IBSClients:
    """Replace the boundary's `IBSClient` by a subclass that records each
    instance and each completed `aclose()`."""
    recorder = IBSClients()

    class RecordingIBSClient(IBSClient):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            recorder.created.append(self)

        async def aclose(self) -> None:
            await super().aclose()
            recorder.closed.append(self)

    monkeypatch.setattr(ibs_product_release, "IBSClient", RecordingIBSClient)
    return recorder
