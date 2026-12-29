"""Shared world, builders, and a fake `src.suse.de` and SMELT for the Git
track release reconciliation tests
(backend/app/services/packages/git_track_release.py and
backend/app/services/packages/detect_git_track_releases.py).

- `GitWorld` is a `CommittedWorld` that also deletes the
  `GitTrackPullRequest` rows of its Tickets' tracks before the inherited
  teardown (their FK to `TicketPackageTrack` is `ON DELETE RESTRICT`), and
  owns one reusable read-only probe session (each probe read ends with a
  rollback, so the next read sees the latest committed state).
- `GitSeed` builds CVEs, Tickets, Git and IBS tracks (status, delivery,
  `fix_evidence_count`, a fixed `created_at`, optional exclusion), catalog
  Products and their (optionally excluded) occurrences below tracks (so two
  tracks can share Products), and stored pull request rows, on a `GitWorld`
  session.
- `FakeGit` serves SMELT codestream lookups and the Gitea API of
  `src.suse.de` by exact URL through an `httpx.MockTransport`: codestream
  locations, branch commits, package entries (submodule or directory),
  `.changes` files per (repository, commit, directory), pull request lists,
  pull requests by number, and the codestream pull request search. It
  records every request and appends `request:<url>` to `events`; an
  unregistered URL is recorded in `unexpected` and answered with HTTP 599
  (a failure, never a silent success), and the consuming fixture asserts
  at teardown that `unexpected` is empty.
- `entry()` and `changes()` build fictional changelogs in the `.changes`
  format (separator lines of 67 hyphens).
- `UnitSessions` (from `tests/support/ibs_product_release.py`) replaces the
  reconciliation's module-level `async_session_factory`; `install_units()`
  installs it.

All data is fictional: CVE identifiers `CVE-2099-NNNNNNNN`, repositories
`fictional-pool/...` and `fictional-products/...`, codestreams `EXAMPLE:...`,
the maintainer `Fictional Maintainer <fictional.maintainer@example.test>`.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final, Literal
from urllib.parse import quote

import httpx
import pytest
from pydantic import MISSING, SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import settings
from app.core.enums import (
    DeliveryStatus,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
    ProductReleaseEvidence,
    Severity,
    TicketStatus,
    WorkflowType,
)
from app.models.cve import CVE
from app.models.cve_cvss_assessment import CVECVSSAssessment
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.product import Product
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.services.packages import git_track_release, ibs_product_download
from app.services.packages.git_track_release import (
    GitTrackReleaseOutcome,
    GitTrackReleaseOutcomeHook,
    UnauthorizedPolicy,
    reconcile_git_track_releases,
)
from app.services.packages.suse_git_client import API_URL, PAGE_LIMIT
from tests.support.ibs_product_release import UnitSessions
from tests.support.suse_cvss import V31_CRITICAL
from tests.support.suse_cvss_races import CommittedWorld
from tests.support.suse_git import (
    SMELT_TEST_API_URL,
    TEST_TOKEN,
    USER_AGENT,
    Responder,
    json_response,
    pull_request,
    raw_response,
    search_item,
    smelt,
)
from tests.support.ticket_mutations import (
    AFTER_EVAL,
    EventRow,
    ignore_reason_for,
    ticket_events_by_id,
)

FETCHER: Final = "detect_git_track_releases"

REFERENCE: Final = "EXAMPLE:SLFO:1.2"
OTHER_REFERENCE: Final = "EXAMPLE:SLFO:1.1"
THIRD_REFERENCE: Final = "EXAMPLE:SLFO:Kernel:1.0"

CODESTREAM_REPO: Final = "fictional-products/SLFO"
OTHER_CODESTREAM_REPO: Final = "fictional-products/SLFO-Legacy"
BRANCH: Final = "slfo-1.2"
OTHER_BRANCH: Final = "slfo-1.1"

PACKAGE: Final = "fictional-package"
SIBLING_PACKAGE: Final = "fictional-sibling"
POOL: Final = "fictional-pool"

SMELT_HOST: Final = "smelt.example.test"
GIT_HOST: Final = "src.suse.de"

TRACK_CREATED: Final = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
"""The `created_at` of every seeded track unless a test states otherwise."""

PR_CREATED: Final = "2026-12-02T10:00:00+01:00"
PR_CREATED_UTC: Final = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
PR_CLOSED: Final = "2026-12-03T12:30:00+01:00"
PR_CLOSED_UTC: Final = datetime(2026, 12, 3, 11, 30, tzinfo=UTC)
BEFORE_TRACK: Final = "2026-11-20T08:00:00+00:00"
"""A merge time before `TRACK_CREATED`."""

SEPARATOR: Final = "-" * 67
MAINTAINER: Final = "Fictional Maintainer <fictional.maintainer@example.test>"
MAINTAINER_EMAIL: Final = "fictional.maintainer@example.test"
CHANGELOG_MARKER: Final = "fictional-changelog-marker"
"""Fictional changelog text that must never reach a row, a log, or an error."""
PR_TITLE: Final = "Fictional pull request title"
PR_BODY: Final = "Fictional description of the change."

TRACK_STATUS_CHANGED: Final = "track_status_changed"

SOURCE_UNOBSERVABLE: Final = "git_track_release_source_unobservable"
TRACK_FAILED: Final = "git_track_release_track_failed"
TRACK_STALE: Final = "git_track_release_track_stale"
RUN_COMPLETED: Final = "git_track_release_run_completed"

Layout = Literal["submodule", "directory"]
Exclusion = Literal["package", "track"]


# ---------------------------------------------------------------------------
# Fictional values
# ---------------------------------------------------------------------------


def commit(label: str) -> str:
    """A fictional SHA-1 commit ID derived from `label`."""
    return hashlib.sha1(label.encode(), usedforsecurity=False).hexdigest()


def commit256(label: str) -> str:
    """A fictional SHA-256 commit ID derived from `label`."""
    return hashlib.sha256(label.encode()).hexdigest()


def blob(content: bytes) -> str:
    """The fictional object ID of a file content: equal contents share it."""
    return hashlib.sha1(content, usedforsecurity=False).hexdigest()


def fresh_cve_id() -> str:
    return f"CVE-2099-{uuid.uuid4().int % 10**8:08d}"


def entry(label: str, *cves: str) -> str:
    """One fictional changelog entry naming `cves`; distinct per `label`."""
    named = f" ({', '.join(cves)})" if cves else ""
    return (
        f"Tue Dec  1 10:00:00 UTC 2026 - {MAINTAINER}\n\n"
        f"- {CHANGELOG_MARKER} {label}{named}"
    )


def changes(*entries: str) -> bytes:
    """A `.changes` file: every entry preceded by a separator line."""
    return "".join(f"{SEPARATOR}\n{text}\n\n" for text in entries).encode()


def fixes(cve: str, count: int, *, label: str = "fix") -> tuple[str, ...]:
    """`count` distinct entries naming `cve`."""
    return tuple(entry(f"{label}-{n}", cve) for n in range(count))


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------


def _segment(value: str) -> str:
    return quote(value, safe="")


def _repo(full_name: str) -> str:
    owner, name = full_name.split("/")
    return f"{API_URL}/repos/{_segment(owner)}/{_segment(name)}"


def branch_url(repository: str, branch: str) -> str:
    return f"{_repo(repository)}/branches/{_segment(branch)}"


def entry_url(repository: str, package: str, ref: str) -> str:
    return f"{_repo(repository)}/contents/{_segment(package)}?ref={ref}"


def listing_url(repository: str, ref: str, directory: str | None = None) -> str:
    suffix = "" if directory is None else f"/{_segment(directory)}"
    return f"{_repo(repository)}/contents{suffix}?ref={ref}"


def raw_url(repository: str, path: str, ref: str) -> str:
    encoded = "/".join(_segment(part) for part in path.split("/"))
    return f"{_repo(repository)}/raw/{encoded}?ref={ref}"


def pulls_url(repository: str, branch: str, state: str, page: int = 1) -> str:
    return (
        f"{_repo(repository)}/pulls?state={state}&base_branch={_segment(branch)}"
        f"&sort=recentupdate&limit={PAGE_LIMIT}&page={page}"
    )


def pull_url(repository: str, number: int) -> str:
    return f"{_repo(repository)}/pulls/{number}"


def search_url(owner: str, repository: str, number: int, page: int = 1) -> str:
    query = _segment(f"{repository}!{number}")
    return (
        f"{API_URL}/repos/issues/search?type=pulls&owner={_segment(owner)}"
        f"&state=all&q={query}&limit={PAGE_LIMIT}&page={page}"
    )


def http_status(code: int) -> Responder:
    return raw_response(b"", status=code)


def raising(error: BaseException) -> Responder:
    def respond(_: httpx.Request) -> httpx.Response:
        raise error

    return respond


# ---------------------------------------------------------------------------
# Fake SMELT and src.suse.de
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Source:
    """One observed source of a package as `FakeGit.observed()` serves it."""

    reference: str
    codestream_repository: str
    branch: str
    codestream_commit: str
    package: str
    repository: str
    """The package repository; the codestream repository for a directory."""
    commit: str
    """The package commit; the codestream commit for a directory."""
    directory: str | None

    @property
    def kind(self) -> GitPullRequestType:
        return (
            GitPullRequestType.PACKAGE
            if self.directory is None
            else GitPullRequestType.CODESTREAM
        )

    @property
    def owner(self) -> str:
        return self.codestream_repository.split("/")[0]


_SEARCH: Final = f"{API_URL}/repos/issues/search?"


class FakeGit:
    """Scripted SMELT and `src.suse.de` responses by exact URL."""

    def __init__(self) -> None:
        self.routes: dict[str, Responder] = {}
        self.requests: list[httpx.Request] = []
        self.unexpected: list[str] = []
        self.events: list[str] = []
        self.on_request: Callable[[httpx.Request], Awaitable[None]] | None = None
        self.default_search = True
        """An unregistered codestream pull request search finds nothing."""

    # -- transport ---------------------------------------------------------

    async def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(request)
        self.events.append(f"request:{url}")
        if self.on_request is not None:
            await self.on_request(request)
        responder = self.routes.get(url)
        if responder is None and self.default_search and url.startswith(_SEARCH):
            return httpx.Response(
                200, json=[], headers={"x-total-count": "0"}, request=request
            )
        if responder is None:
            self.unexpected.append(url)
            return httpx.Response(599, request=request)
        return responder(request)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(self.handler),
            headers={"user-agent": USER_AGENT},
        )

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]

    def count(self, url: str) -> int:
        return self.urls.count(url)

    def add(self, url: str, responder: Responder) -> None:
        self.routes[url] = responder

    def json(self, url: str, body: Any, *, total: int | None = None) -> None:
        self.add(url, json_response(body, total=total))

    # -- SMELT -------------------------------------------------------------

    def lookup(
        self,
        reference: str,
        *,
        url: str | MISSING | None = MISSING,
        repository: str = CODESTREAM_REPO,
        branch: str = BRANCH,
        codestream_type: str = "SLFO",
        name: str | None = None,
    ) -> None:
        """The SMELT lookup of `reference`; `url` defaults to the accepted
        address of `repository#branch`, `None` omits it."""
        codestream: dict[str, Any] = {
            "name": reference if name is None else name,
            "type": codestream_type,
        }
        if url is MISSING:
            codestream["url"] = f"https://{GIT_HOST}/{repository}#{branch}"
        elif url is not None:
            codestream["url"] = url
        self.json(
            smelt(reference),
            {
                "status": "success",
                "data": {
                    "results": [{"codestream": codestream, "package": PACKAGE}],
                    "page": 1,
                    "page_size": 1,
                    "has_next": False,
                    "has_previous": False,
                },
            },
        )

    def unknown(self, reference: str) -> None:
        """SMELT does not know `reference` (an empty result)."""
        self.json(
            smelt(reference),
            {
                "status": "success",
                "data": {
                    "results": [],
                    "page": 1,
                    "page_size": 1,
                    "has_next": False,
                    "has_previous": False,
                },
            },
        )

    # -- src.suse.de -------------------------------------------------------

    def branch(self, repository: str, branch: str, ref: str) -> None:
        self.json(
            branch_url(repository, branch), {"name": branch, "commit": {"id": ref}}
        )

    def submodule_entry(
        self, repository: str, package: str, ref: str, *, target: str, url: str
    ) -> None:
        self.json(
            entry_url(repository, package, ref),
            {
                "name": package,
                "path": package,
                "type": "submodule",
                "sha": target,
                "submodule_git_url": url,
            },
        )

    def other_entry(self, repository: str, package: str, ref: str) -> None:
        self.json(
            entry_url(repository, package, ref),
            {"name": package, "path": package, "type": "file", "sha": commit(package)},
        )

    def absent_entry(self, repository: str, package: str, ref: str) -> None:
        self.add(entry_url(repository, package, ref), http_status(404))

    def state(
        self,
        repository: str,
        ref: str,
        *entries: str,
        directory: str | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> None:
        """The package directory at `ref`: one `{package}.changes` with
        `entries`, or the given `files`; an empty mapping lists no file."""
        if files is None:
            name = f"{directory or repository.split('/')[1]}.changes"
            files = {name: changes(*entries)}
        listing = []
        for name, content in files.items():
            path = name if directory is None else f"{directory}/{name}"
            listing.append(
                {
                    "name": name,
                    "path": path,
                    "type": "file",
                    "sha": blob(content),
                    "size": len(content),
                }
            )
            self.add(raw_url(repository, path, ref), raw_response(content))
        self.json(listing_url(repository, ref, directory), listing)

    def observed(
        self,
        *entries: str,
        reference: str = REFERENCE,
        package: str = PACKAGE,
        layout: Layout = "submodule",
        codestream_repository: str = CODESTREAM_REPO,
        branch: str = BRANCH,
        repository: str | None = None,
        submodule_url: str | None = None,
        codestream_commit: str | None = None,
        package_commit: str | None = None,
        lookup: bool = True,
    ) -> Source:
        """An observed source: the SMELT location, the branch commit, the
        package entry, its changelog with `entries`, and empty open and
        closed pull request lists of the package repository."""
        cs_commit = codestream_commit or commit(f"{reference}:{codestream_repository}")
        if lookup:
            self.lookup(reference, repository=codestream_repository, branch=branch)
            self.branch(codestream_repository, branch, cs_commit)
        if layout == "submodule":
            repository = repository or f"{POOL}/{package}"
            target = package_commit or commit(f"{reference}:{repository}")
            self.submodule_entry(
                codestream_repository,
                package,
                cs_commit,
                target=target,
                url=submodule_url or f"../../{repository}",
            )
            self.state(repository, target, *entries)
            source = Source(
                reference,
                codestream_repository,
                branch,
                cs_commit,
                package,
                repository,
                target,
                None,
            )
        else:
            self.state(codestream_repository, cs_commit, *entries, directory=package)
            source = Source(
                reference,
                codestream_repository,
                branch,
                cs_commit,
                package,
                codestream_repository,
                cs_commit,
                package,
            )
        self.open_pulls(source)
        self.closed_pulls(source)
        return source

    def package_state(
        self,
        source: Source,
        ref: str,
        *entries: str,
        files: Mapping[str, bytes] | None = None,
    ) -> None:
        """The package directory of `source` at another commit `ref`."""
        self.state(
            source.repository, ref, *entries, directory=source.directory, files=files
        )

    def open_pulls(self, source: Source, *items: dict[str, Any]) -> None:
        self.json(
            pulls_url(source.repository, source.branch, "open"),
            list(items),
            total=len(items),
        )

    def closed_pulls(self, source: Source, *items: dict[str, Any]) -> None:
        self.json(
            pulls_url(source.repository, source.branch, "closed"),
            list(items),
            total=len(items),
        )

    def pr(
        self,
        source: Source,
        number: int,
        *,
        head: Sequence[str] | None = (),
        base: Sequence[str] | None = (),
        state: Literal["open", "merged", "closed"] = "open",
        created_at: str = PR_CREATED,
        closed_at: str | None = None,
        base_branch: str | None = None,
        repository: str | None = None,
        head_commit: str | None = None,
        merge_base: str | None = None,
        serve: bool = False,
    ) -> dict[str, Any]:
        """A pull request item of `source`, with the package state at its
        head commit (`head` entries) and at its merge base (`base`
        entries) registered; `None` registers none. `serve` also serves it
        by number."""
        repo = repository or source.repository
        head_ref = head_commit or commit(f"{repo}!{number}:head")
        base_ref = (
            merge_base if merge_base is not None else commit(f"{repo}!{number}:base")
        )
        if head is not None:
            self.package_state(source, head_ref, *head)
        if base is not None and base_ref:
            self.package_state(source, base_ref, *base)
        if state != "open" and closed_at is None:
            closed_at = PR_CLOSED
        item = pull_request(
            number,
            repository=repo,
            state="open" if state == "open" else "closed",
            merged=state == "merged",
            base_branch=base_branch or source.branch,
            head=head_ref,
            merge_base=base_ref,
            created_at=created_at,
            closed_at=closed_at if state != "open" else None,
        )
        if serve:
            self.serve(item)
        return item

    def serve(self, item: dict[str, Any]) -> None:
        """Serve `item` by its number in its base repository."""
        self.json(pull_url(item["base"]["repo"]["full_name"], item["number"]), item)

    def gone(self, repository: str, number: int, code: int = 404) -> None:
        """The pull request no longer exists (HTTP 404) or was moved."""
        self.add(pull_url(repository, number), http_status(code))

    def search(
        self, source: Source, package_number: int, *items: dict[str, Any]
    ) -> None:
        """The codestream pull request search for `{package repository}!{n}`."""
        self.json(
            search_url(source.owner, source.repository, package_number),
            list(items),
            total=len(items),
        )

    def codestream_pr(
        self,
        source: Source,
        number: int,
        *,
        names: Iterable[int],
        state: Literal["open", "merged", "closed"] = "open",
        created_at: str = PR_CREATED,
        closed_at: str | None = None,
        base_branch: str | None = None,
        body_repository: str | None = None,
    ) -> dict[str, Any]:
        """A codestream pull request of `source` that names the package pull
        requests `names` on `PR:` lines; served by number. Returns its
        search item."""
        if state != "open" and closed_at is None:
            closed_at = PR_CLOSED
        item = pull_request(
            number,
            repository=source.codestream_repository,
            state="open" if state == "open" else "closed",
            merged=state == "merged",
            base_branch=base_branch or source.branch,
            head=commit(f"{source.codestream_repository}!{number}:head"),
            merge_base=commit(f"{source.codestream_repository}!{number}:base"),
            created_at=created_at,
            closed_at=closed_at if state != "open" else None,
        )
        self.serve(item)
        lines = "\n".join(
            f"PR: {body_repository or source.repository}!{n}" for n in names
        )
        return search_item(
            number,
            repository=source.codestream_repository,
            body=f"{PR_BODY}\n\n{lines}\n",
        )


def install_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fictional SMELT API and the fictional `SUSE_GIT_TOKEN`."""
    monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)
    monkeypatch.setattr(settings, "suse_git_token", SecretStr(TEST_TOKEN))


def record_sleeps(monkeypatch: pytest.MonkeyPatch, events: list[str]) -> list[float]:
    """Replace the request spacer's `asyncio.sleep` by a recorder that also
    appends `sleep:<delay>` to `events`."""
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        sleeps.append(delay)
        events.append(f"sleep:{delay}")

    monkeypatch.setattr(ibs_product_download, "asyncio", SimpleNamespace(sleep=sleep))
    return sleeps


# ---------------------------------------------------------------------------
# Committed world and builders
# ---------------------------------------------------------------------------


class GitWorld(CommittedWorld):
    """`CommittedWorld` that also deletes the pull request rows of its
    Tickets' tracks before the inherited teardown, and owns one reusable
    read-only probe session."""

    _probe: AsyncSession | None = None

    async def probe(self) -> AsyncSession:
        if self._probe is None:
            self._probe = await self.open_session()
        return self._probe

    async def cleanup(self) -> None:
        await self._release()
        await self.session.rollback()
        packages = select(TicketPackage.id).where(
            TicketPackage.ticket_id.in_(self.ticket_ids)
        )
        tracks = select(TicketPackageTrack.id).where(
            TicketPackageTrack.ticket_package_id.in_(packages)
        )
        await self.session.execute(
            delete(GitTrackPullRequest).where(
                GitTrackPullRequest.ticket_package_track_id.in_(tracks)
            )
        )
        await self.session.commit()
        await super().cleanup()


@dataclass(frozen=True, slots=True)
class GitTrack:
    """One persisted track and its semantic locator."""

    id: uuid.UUID
    package_id: uuid.UUID
    ticket_id: uuid.UUID
    cve_id: str | None
    package_name: str
    reference: str

    @property
    def cve(self) -> str:
        assert self.cve_id is not None
        return self.cve_id

    def fixed_event(self, old: PackageStatus = PackageStatus.ANALYSIS) -> EventRow:
        """The one system `track_status_changed` of an effective `FIXED`."""
        return EventRow(
            TRACK_STATUS_CHANGED,
            None,
            old.value,
            PackageStatus.FIXED.value,
            None,
            {"track": self.reference, "package": self.package_name},
        )


class GitSeed:
    """Builds Git track release data on `session`; when `world` is given,
    records every CVE, Ticket, and Product for its teardown.

    Packages are shared per `(Ticket, package name)`; every `track()` call
    creates a new track."""

    def __init__(self, session: AsyncSession, world: CommittedWorld | None = None):
        self.session = session
        self.world = world
        self._cves: dict[uuid.UUID, str | None] = {}
        self._packages: dict[tuple[uuid.UUID, str], TicketPackage] = {}

    async def cve(self, *, assessed: bool = False, cve_id: str | None = None) -> CVE:
        cve = CVE(
            cve_id=cve_id or fresh_cve_id(),
            severity=Severity.CRITICAL.value if assessed else None,
        )
        self.session.add(cve)
        await self.session.flush()
        if self.world is not None:
            self.world.cve_ids.append(cve.id)
        if assessed:
            self.session.add(
                CVECVSSAssessment(
                    cve_id=cve.id, provider_name="SUSE", **V31_CRITICAL.columns()
                )
            )
            await self.session.flush()
        return cve

    async def ticket(
        self,
        status: TicketStatus = TicketStatus.ANALYSIS,
        *,
        with_cve: bool = True,
        assessed: bool = False,
        cve_id: str | None = None,
    ) -> Ticket:
        """A Ticket; a `Duplicated` one points at a fresh CVE-less
        canonical `Analysis` Ticket."""
        cve = await self.cve(assessed=assessed, cve_id=cve_id) if with_cve else None
        duplicate_of_id = None
        if status is TicketStatus.DUPLICATED:
            canonical = await self.ticket(TicketStatus.ANALYSIS, with_cve=False)
            duplicate_of_id = canonical.id
        ticket = Ticket(
            status=status.value,
            ignore_reason=ignore_reason_for(status),
            cve_id=cve.id if cve is not None else None,
            duplicate_of_id=duplicate_of_id,
        )
        self.session.add(ticket)
        await self.session.flush()
        if self.world is not None:
            self.world.ticket_ids.append(ticket.id)
        self._cves[ticket.id] = cve.cve_id if cve is not None else None
        return ticket

    async def track(
        self,
        ticket: Ticket,
        reference: str = REFERENCE,
        *,
        package_name: str = PACKAGE,
        workflow: WorkflowType = WorkflowType.GIT,
        status: PackageStatus = PackageStatus.ANALYSIS,
        delivery_status: DeliveryStatus = DeliveryStatus.PENDING,
        fix_evidence_count: int | None = None,
        excluded: Exclusion | None = None,
        created_at: datetime = TRACK_CREATED,
        products: Sequence[Product] = (),
        eligible: bool = True,
    ) -> GitTrack:
        """One track below the (shared) package, with an occurrence of each
        of `products`."""
        excluded_at = datetime(2026, 11, 1, tzinfo=UTC)
        package = self._packages.get((ticket.id, package_name))
        if package is None:
            package = TicketPackage(
                ticket_id=ticket.id,
                package_name=package_name,
                deleted_at=excluded_at if excluded == "package" else None,
            )
            self.session.add(package)
            await self.session.flush()
            self._packages[(ticket.id, package_name)] = package
        track = TicketPackageTrack(
            ticket_package_id=package.id,
            workflow_type=workflow.value,
            reference=reference,
            status=status.value,
            delivery_status=delivery_status.value,
            fix_evidence_count=fix_evidence_count,
            deleted_at=excluded_at if excluded == "track" else None,
            created_at=created_at,
        )
        self.session.add(track)
        await self.session.flush()
        result = GitTrack(
            id=track.id,
            package_id=package.id,
            ticket_id=ticket.id,
            cve_id=self._cves[ticket.id],
            package_name=package_name,
            reference=reference,
        )
        for product in products:
            await self.occurrence(result, product, eligible=eligible)
        return result

    async def product(self, *, general_support_end_date: Any = AFTER_EVAL) -> Product:
        """A catalog Product (in support on `EVAL` by default)."""
        suffix = uuid.uuid4().hex[:10]
        product = Product(
            name=f"Example Product {suffix}",
            version="1",
            display_name=f"EP {suffix}",
            cpe=f"cpe:/o:example:product:{suffix}",
            catalog_last_seen_at=datetime(2090, 1, 1, tzinfo=UTC),
            general_support_end_date=general_support_end_date,
        )
        self.session.add(product)
        await self.session.flush()
        if self.world is not None:
            self.world.product_ids.append(product.id)
        return product

    async def occurrence(
        self,
        track: GitTrack,
        product: Product,
        *,
        eligible: bool = True,
        released_at: datetime | None = None,
        excluded: bool = False,
    ) -> uuid.UUID:
        """One occurrence of `product` below `track`; `excluded` sets its
        own `deleted_at`."""
        occurrence = TicketPackageProduct(
            ticket_package_track_id=track.id,
            product_id=product.id,
            eligible=eligible,
            release_evidence=(
                None if released_at is None else ProductReleaseEvidence.ADVISORY
            ),
            released_at=released_at,
            deleted_at=datetime(2026, 11, 1, tzinfo=UTC) if excluded else None,
        )
        self.session.add(occurrence)
        await self.session.flush()
        return occurrence.id

    async def row(
        self,
        track: GitTrack,
        number: int,
        *,
        repository: str = f"{POOL}/{PACKAGE}",
        pull_request_type: GitPullRequestType = GitPullRequestType.PACKAGE,
        state: GitPullRequestState = GitPullRequestState.OPEN,
        created_at: datetime = PR_CREATED_UTC,
        closed_at: datetime | None = None,
    ) -> None:
        """One stored pull request row of `track`."""
        if state is not GitPullRequestState.OPEN and closed_at is None:
            closed_at = PR_CLOSED_UTC
        self.session.add(
            GitTrackPullRequest(
                ticket_package_track_id=track.id,
                pull_request_type=pull_request_type.value,
                repository=repository,
                number=number,
                state=state.value,
                upstream_created_at=created_at,
                upstream_closed_at=closed_at,
            )
        )
        await self.session.flush()

    async def commit(self) -> None:
        await self.session.commit()


# ---------------------------------------------------------------------------
# Invocation
# ---------------------------------------------------------------------------


def install_units(
    monkeypatch: pytest.MonkeyPatch, factory: async_sessionmaker[AsyncSession]
) -> UnitSessions:
    sessions = UnitSessions(factory)
    monkeypatch.setattr(git_track_release, "async_session_factory", sessions)
    return sessions


async def reconcile(
    fake: FakeGit,
    tracks: Iterable[GitTrack | uuid.UUID],
    *,
    hook: GitTrackReleaseOutcomeHook | None = None,
    request_delay: float = 0.0,
    unauthorized: UnauthorizedPolicy = "raise",
    ticket_id: uuid.UUID | None = None,
    token: str = TEST_TOKEN,
) -> list[GitTrackReleaseOutcome]:
    """One invocation over a fresh client of `fake`."""
    ids = [t.id if isinstance(t, GitTrack) else t for t in tracks]
    async with fake.client() as client:
        return await reconcile_git_track_releases(
            ids,
            http_client=client,
            token=token,
            fetcher_name=FETCHER,
            request_delay=request_delay,
            on_outcome=hook,
            unauthorized=unauthorized,
            ticket_id=ticket_id,
        )


def kinds(outcomes: Iterable[GitTrackReleaseOutcome]) -> dict[uuid.UUID, str]:
    """`{track ID: kind}`, asserting one outcome per track."""
    result: dict[uuid.UUID, str] = {}
    for outcome in outcomes:
        assert outcome.track_id not in result, "two outcomes for one track"
        result[outcome.track_id] = outcome.kind
    return result


def commit_error(
    sqlstate: str | None, *, connection_invalidated: bool = False
) -> DBAPIError:
    """A commit failure; with a non-connection SQLSTATE on a valid
    connection it is definite, otherwise ambiguous."""

    class _DriverError(Exception):
        def __init__(self) -> None:
            super().__init__("fictional driver failure")
            if sqlstate is not None:
                self.sqlstate = sqlstate

    return OperationalError(
        "COMMIT",
        None,
        _DriverError(),
        connection_invalidated=connection_invalidated,
    )


# ---------------------------------------------------------------------------
# Committed state and logs
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TrackState:
    status: str
    delivery_status: str
    fix_evidence_count: int | None


async def track_state(world: GitWorld, track: GitTrack) -> TrackState:
    probe = await world.probe()
    row = (
        await probe.execute(
            select(
                TicketPackageTrack.status,
                TicketPackageTrack.delivery_status,
                TicketPackageTrack.fix_evidence_count,
            ).where(TicketPackageTrack.id == track.id)
        )
    ).one()
    await probe.rollback()
    return TrackState(*row)


@dataclass(frozen=True, slots=True)
class Row:
    pull_request_type: str
    repository: str
    number: int
    state: str
    upstream_created_at: datetime
    upstream_closed_at: datetime | None


def row(
    number: int,
    *,
    repository: str = f"{POOL}/{PACKAGE}",
    pull_request_type: GitPullRequestType = GitPullRequestType.PACKAGE,
    state: GitPullRequestState = GitPullRequestState.OPEN,
    created_at: datetime = PR_CREATED_UTC,
    closed_at: datetime | None = None,
) -> Row:
    """An expected stored row."""
    if state is not GitPullRequestState.OPEN and closed_at is None:
        closed_at = PR_CLOSED_UTC
    return Row(
        pull_request_type.value, repository, number, state.value, created_at, closed_at
    )


async def rows_of(world: GitWorld, track: GitTrack) -> list[Row]:
    """The committed pull request rows of `track` by repository and number."""
    probe = await world.probe()
    found = (
        await probe.execute(
            select(
                GitTrackPullRequest.pull_request_type,
                GitTrackPullRequest.repository,
                GitTrackPullRequest.number,
                GitTrackPullRequest.state,
                GitTrackPullRequest.upstream_created_at,
                GitTrackPullRequest.upstream_closed_at,
            )
            .where(GitTrackPullRequest.ticket_package_track_id == track.id)
            .order_by(GitTrackPullRequest.repository, GitTrackPullRequest.number)
        )
    ).all()
    await probe.rollback()
    return [Row(*values) for values in found]


async def events_of(world: GitWorld, ticket_id: uuid.UUID) -> list[EventRow]:
    probe = await world.probe()
    events = await ticket_events_by_id(probe, ticket_id)
    await probe.rollback()
    return events


async def ticket_status(world: GitWorld, ticket_id: uuid.UUID) -> str:
    probe = await world.probe()
    value = (
        await probe.execute(select(Ticket.status).where(Ticket.id == ticket_id))
    ).scalar_one()
    await probe.rollback()
    return value


async def ticket_locked(world: GitWorld, ticket_id: uuid.UUID) -> bool:
    """Whether another transaction holds a lock on the Ticket row."""
    probe = await world.probe()
    try:
        await probe.execute(
            select(Ticket.id).where(Ticket.id == ticket_id).with_for_update(nowait=True)
        )
    except DBAPIError:
        await probe.rollback()
        return True
    await probe.rollback()
    return False


def logged(logs: Sequence[Mapping[str, Any]], name: str) -> list[Mapping[str, Any]]:
    return [log for log in logs if log["event"] == name]


def own(logs: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The detector's own events."""
    return [log for log in logs if str(log["event"]).startswith("git_track_release_")]


def track_failed(
    track: GitTrack, reason_category: str, http_status: int | None = None
) -> dict[str, Any]:
    expected: dict[str, Any] = {
        "event": TRACK_FAILED,
        "log_level": "warning",
        "ticket_id": str(track.ticket_id),
        "track_id": str(track.id),
        "package_name": track.package_name,
        "codestream": track.reference,
        "reason_category": reason_category,
        "fetcher_name": FETCHER,
    }
    if http_status is not None:
        expected["http_status"] = http_status
    return expected


def track_stale(track: GitTrack) -> dict[str, Any]:
    return {
        "event": TRACK_STALE,
        "log_level": "info",
        "ticket_id": str(track.ticket_id),
        "track_id": str(track.id),
        "package_name": track.package_name,
        "codestream": track.reference,
    }


def source_unobservable(
    reference: str, package: str, count: int, reason_category: str
) -> dict[str, Any]:
    return {
        "event": SOURCE_UNOBSERVABLE,
        "log_level": "warning",
        "codestream": reference,
        "package_name": package,
        "affected_track_count": count,
        "reason_category": reason_category,
    }


def run_completed(
    selected: int,
    created: int = 0,
    updated: int = 0,
    no_op: int = 0,
    failed: int = 0,
    ticket_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    expected: dict[str, Any] = {
        "event": RUN_COMPLETED,
        "log_level": "info",
        "selected": selected,
        "created": created,
        "updated": updated,
        "no_op": no_op,
        "failed": failed,
    }
    if ticket_id is not None:
        expected["ticket_id"] = str(ticket_id)
    return expected
