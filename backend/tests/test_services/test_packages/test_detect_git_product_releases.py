"""Tests for the `detect_git_product_releases` fetcher
(backend/app/services/packages/detect_git_product_releases.py): class
contract and registration, the catch-up roster, `run()` finalization over
the real `BaseFetcher.run()`, the request delay, `catch_up()`, and the
`run_catch_up` composition.

Owning specifications:

- docs/features/packages/git-product-release-detection.md (Fetcher:
  `detect_git_product_releases` properties, Algorithm, Request Delay,
  Catch-Up, Error Handling, Metrics and Run Status; Local Mutation and
  Concurrency: per-occurrence finalization; Testing Requirements 8 and 9).
- docs/features/platform/fetcher-infrastructure.md (Per-Ticket Catch-Up:
  Celery task wrapper, Interface contract, Fetcher inventory; Data Model,
  FetcherConfig, Request Delay; Error Message Sanitization and the
  `SoftTimeLimitExceeded` convention; Fetcher Discovery; Redbeat Entry
  Structure).
- docs/features/platform/testing-strategy.md (Fetcher Outcome and Effect
  Accounting, including the release-detector per-unit finalizer exception:
  a commit failure terminates the run before any terminal or effect
  metric).
- docs/features/packages/package-service.md (`run_ticket_convergence()`,
  the catch-up roster; `add_package_to_ticket()` step 9, the package-add
  catch-ups).

The reconciliation boundary itself (selection, tiers, both kinds of
evidence, stages, races, failure conversion, commit and drain, logs) is
covered by `test_git_product_release.py`; this module tests the
fetcher-level composition around it and reuses the helpers of
`tests/support/git_product_release.py` and
`tests/support/ibs_product_release.py`.

The boundary's module-level `async_session_factory` is replaced by
`UnitSessions` over `real_session_factory`, `task_publication.publish_task`
by a recorder, `IBS_DOWNLOAD_BASE_URL` by the fictional `TEST_BASE_URL`, and
`base_fetcher.create_http_client` by a factory that records each call and
returns a client over the in-process `ProductServer`, so no test reaches a
broker or the network. The `run()` tests also redirect `base_fetcher`'s
session factory and own committed `FetcherConfig`/`FetcherRun` rows under a
test-only name (deleted at teardown); the `run_catch_up` tests own the
committed `FetcherConfig` row of the production name. Each pytest-xdist
worker owns its database and runs one test at a time, so the unrestricted
periodic selection sees only the rows a test committed. The package
service's evaluation date is pinned to `EVAL`. Unless a test states
otherwise, each occurrence sits below its own `Analysis` Ticket with its
own CVE and an `ANALYSIS`/`PENDING` Git track of `example`, and holds a
Product whose only current association is `SERVER`. All data is fictional.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final
from unittest.mock import Mock

import httpx
import pytest
from celery import Celery
from celery.exceptions import OperationalError as KombuOperationalError
from celery.exceptions import SoftTimeLimitExceeded
from redbeat import RedBeatSchedulerEntry
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.contextvars import (
    bind_contextvars,
    merge_contextvars,
    unbind_contextvars,
)
from structlog.testing import capture_logs

import app.services.base_fetcher as base_fetcher_module
import app.services.fetcher_discovery  # noqa: F401
from app.config import settings
from app.core.enums import ProductReleaseEvidence, TicketStatus, WorkflowType
from app.database import detach_post_commit_callbacks
from app.models.fetcher_config import FetcherConfig
from app.models.fetcher_run import FetcherRun
from app.models.product import Product
from app.models.system_setting import SystemSetting
from app.models.ticket import Ticket
from app.models.ticket_package_product import TicketPackageProduct
from app.services import package_service, task_publication
from app.services.base_fetcher import (
    FETCHER_REGISTRY,
    BaseFetcher,
    FetcherError,
    FetcherRunConfig,
    get_catch_up_fetchers,
)
from app.services.fetcher_bootstrap import bootstrap_fetcher_configs
from app.services.fetcher_schedule import reconcile_beat_schedule
from app.services.http_client import create_http_client, is_retryable_condition
from app.services.package_service import run_ticket_convergence
from app.services.packages import detect_git_product_releases as detector
from app.services.packages import git_product_release
from app.services.packages import ibs_product_download as download
from app.services.packages.detect_git_product_releases import (
    DetectGitProductReleases,
)
from app.services.packages.git_product_release_evidence import evaluate_advisory
from app.tasks import fetchers
from tests.support.cve_catch_up import (
    FakeEngine,
    delete_fetcher_rows,
    fetcher_run_count,
    seed_fetcher_config,
)
from tests.support.cvss_chain import DEFAULT_VERSION
from tests.support.git_product_release import (
    BCI,
    FETCHER,
    GIT_REFERENCE,
    ISSUED,
    MICRO,
    OCCURRENCE_FAILED,
    OCCURRENCE_STALE,
    REPOSITORY_FAILED,
    RUN_COMPLETED,
    SERVER,
    ProductServer,
    build,
    install_units,
    occurrence_failed,
    occurrence_stale,
    released_event,
    repository_failed,
    run_completed,
    security,
    ships,
    updates,
)
from tests.support.ibs_download import TEST_BASE_URL, xml_response
from tests.support.ibs_product_release import (
    Occurrence,
    Publish,
    ReleaseWorld,
    Seed,
    UnitSessions,
    events_of,
    logged,
    publication_failed,
    published,
    register_after_release,
    release_evidence,
    released_at,
    released_events,
)
from tests.support.module_imports import APP_ROOT, imported_modules
from tests.support.package_addition import (
    PackageSmelt,
    add,
    by_fetcher,
    codestream,
    git_track_catch_up,
    publish,
    request_catch_up,
)
from tests.support.package_records import catalog_product
from tests.support.smelt import SMELT_TEST_API_URL
from tests.support.suse_cvss_races import SessionStatementRecorder
from tests.support.ticket_mutations import (
    EVAL,
    TicketFactory,
    cveless,
    ignore_reason_for,
)

Factory = Callable[[], Awaitable[AsyncSession]]
Outcome = tuple[str, int, int, int, int]
"""`(status, succeeded, created, updated, failed)` of one finalized run."""

NAME: Final = FETCHER
SCHEDULE: Final = "30 4 * * *"
DESCRIPTION: Final = (
    "Reconcile unreleased active-Ticket Product occurrences below Git tracks "
    "against validated advisories, shipped builds, and the changelogs of the "
    "builds that the published Product repositories ship"
)
TIMEOUT: Final = httpx.Timeout(10.0, read=120.0)
ENUMERATION_FAILED: Final = "Failed to enumerate Git Product release candidates"
RUN_CATCH_UP: Final = "run_catch_up"

ADVISORY_ID: Final = "SUSE-FLES-16.0-1"
ISSUED_AT: Final = datetime.fromtimestamp(ISSUED, UTC)
ISSUED_Z: Final = "2024-05-30T11:34:14Z"
OTHER_CVE: Final = "CVE-2099-99999999"
"""A CVE that no seeded Ticket carries."""

WINNER_AT: Final = datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC)
"""A concurrent winner's committed release instant."""

SECRET: Final = "fictional-secret"
INTERNAL_URL: Final = f"https://ibs-user:{SECRET}@download.internal.example.test/ibs"
"""A fictional internal URL with credentials; never public or logged."""

BROKER_FAILURE: Final = f"redis://sentinel:{SECRET}@broker.example.test:6379/1 down"

GIT_REF: Final = "fictional/slfo-1.1"
IBS_REF: Final = "Fictional:Product:15-SP7:Update"
PKG: Final = "fictional-libexample"
"""The package and track references of the package-addition test."""

_REAL_CREATE_HTTP_CLIENT = create_http_client

_RUN_CONFIG: Final = FetcherRunConfig(
    hard_time_limit_seconds=3600, request_delay=0, custom_settings={}
)


# ---------------------------------------------------------------------------
# Substitutes and fixtures
# ---------------------------------------------------------------------------


@dataclass
class _Clients:
    """Substitute for `base_fetcher.create_http_client`: records each call
    and returns a client over `server` with the requested options; when
    `events` is set, appends `"http"` to it per request."""

    server: ProductServer
    events: list[str] | None = None
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    created: list[httpx.AsyncClient] = field(default_factory=list)

    def __call__(self, name: str, **options: Any) -> httpx.AsyncClient:
        self.calls.append((name, options))

        def handle(request: httpx.Request) -> httpx.Response:
            if self.events is not None:
                self.events.append("http")
            return self.server(request)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handle), **options)
        self.created.append(client)
        return client


@pytest.fixture(autouse=True)
def configured_base(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fetcher calls the boundary without `base_url`: redirect the
    validated `IBS_DOWNLOAD_BASE_URL` to the fictional origin."""
    monkeypatch.setattr(settings, "ibs_download_base_url", TEST_BASE_URL)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def publication(monkeypatch: pytest.MonkeyPatch) -> Publish:
    recorder = Publish()
    monkeypatch.setattr(task_publication, "publish_task", recorder)
    return recorder


@pytest.fixture
def server() -> ProductServer:
    return ProductServer()


@pytest.fixture(autouse=True)
def clients(server: ProductServer, monkeypatch: pytest.MonkeyPatch) -> _Clients:
    recorder = _Clients(server)
    monkeypatch.setattr(base_fetcher_module, "create_http_client", recorder)
    return recorder


@pytest.fixture
def units(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> UnitSessions:
    return install_units(monkeypatch, real_session_factory)


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[ReleaseWorld]:
    created = ReleaseWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


@pytest.fixture
def metric_helpers(monkeypatch: pytest.MonkeyPatch) -> dict[str, Mock]:
    """Spies replacing the four `BaseFetcher` metric helpers."""
    spies = {}
    for helper in (
        "record_succeeded",
        "record_failed",
        "record_created",
        "record_updated",
    ):
        spies[helper] = Mock()
        monkeypatch.setattr(BaseFetcher, helper, spies[helper])
    return spies


async def _git(seed: Seed, ticket: Ticket, product: Product) -> Occurrence:
    return await seed.occurrence(
        ticket, product, workflow=WorkflowType.GIT, reference=GIT_REFERENCE
    )


async def _seeded(
    world: ReleaseWorld,
    count: int = 1,
    *,
    status: TicketStatus = TicketStatus.ANALYSIS,
    current: tuple[str, ...] = (SERVER,),
) -> list[Occurrence]:
    """`count` committed Git occurrences, each below its own Ticket and
    Product, in occurrence-ID order."""
    seed = Seed(world.session, world)
    created = []
    for _ in range(count):
        ticket = await seed.ticket(status)
        product = await seed.product(current=current)
        created.append(await _git(seed, ticket, product))
    await seed.commit()
    return sorted(created, key=lambda occurrence: occurrence.id)


def _serve(
    server: ProductServer, *occurrences: Occurrence, issued: int = ISSUED
) -> None:
    """`SERVER` with one stable security advisory of `example` naming the
    CVE of every given occurrence, and a `primary` that ships nothing, so
    that an occurrence without a match completes its shipped changelog
    evaluation without evidence."""
    cves = [o.cve_id for o in occurrences if o.cve_id is not None]
    server.add(
        SERVER,
        updateinfo=updates(security(ADVISORY_ID, *cves, issued=issued)),
        primary=ships(),
    )


async def _shipped_world(
    world: ReleaseWorld, server: ProductServer
) -> tuple[Occurrence, Occurrence]:
    """One Ticket with a `SERVER` occurrence whose repository holds a
    matching advisory (advisory stage) and a `BCI` occurrence below the same
    track whose repository ships that advisory's build (build stage)."""
    seed = Seed(world.session, world)
    ticket = await seed.ticket()
    advisory_occurrence = await _git(seed, ticket, await seed.product(current=[SERVER]))
    build_occurrence = await _git(seed, ticket, await seed.product(current=[BCI]))
    await seed.commit()
    assert advisory_occurrence.cve_id is not None
    server.add(
        SERVER, updateinfo=updates(security(ADVISORY_ID, advisory_occurrence.cve_id))
    )
    server.add(BCI, primary=ships(build()))
    return advisory_occurrence, build_occurrence


async def _commit(world: ReleaseWorld, *statements: Any) -> None:
    session = await world.open_session()
    for statement in statements:
        await session.execute(statement)
    await session.commit()


def _after_advisory(
    monkeypatch: pytest.MonkeyPatch, action: Callable[[], Awaitable[None]]
) -> None:
    """Run `action` once, after the first occurrence's advisory traversal
    (its repository I/O) and before any per-occurrence transaction."""
    original = evaluate_advisory
    done: list[bool] = []

    async def evaluating(*args: Any, **kwargs: Any) -> Any:
        result = await original(*args, **kwargs)
        if not done:
            done.append(True)
            await action()
        return result

    monkeypatch.setattr(git_product_release, "evaluate_advisory", evaluating)


def _leaves(
    world: ReleaseWorld, ticket_id: uuid.UUID, status: TicketStatus
) -> Callable[[], Awaitable[None]]:
    """A committed concurrent change moving the Ticket to `status`."""

    async def change() -> None:
        values: dict[str, Any] = {
            "status": status.value,
            "ignore_reason": ignore_reason_for(status),
        }
        if status is TicketStatus.DUPLICATED:
            seed = Seed(world.session, world)
            canonical = await seed.ticket(with_cve=False)
            await seed.commit()
            values["duplicate_of_id"] = canonical.id
        await _commit(
            world, update(Ticket).where(Ticket.id == ticket_id).values(**values)
        )

    return change


def _released_concurrently(
    world: ReleaseWorld, occurrence: Occurrence
) -> Callable[[], Awaitable[None]]:
    return lambda: _commit(
        world,
        update(TicketPackageProduct)
        .where(TicketPackageProduct.id == occurrence.id)
        .values(
            release_evidence=ProductReleaseEvidence.ADVISORY, released_at=WINNER_AT
        ),
    )


# ---------------------------------------------------------------------------
# run() harness: committed FetcherConfig and FetcherRun under a test name
# ---------------------------------------------------------------------------


class _Runs:
    """Commits one `running` FetcherRun per `start()` and reads it back."""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory
        self.fetcher_name = f"test_git_release_run_{uuid.uuid4().hex[:12]}"
        self.configured = False

    async def start(self) -> uuid.UUID:
        async with self._factory() as session:
            if not self.configured:
                session.add(
                    FetcherConfig(
                        fetcher_name=self.fetcher_name,
                        enabled=True,
                        run_timeout=3600,
                        request_delay=0,
                        custom_settings={},
                    )
                )
                self.configured = True
            run = FetcherRun(
                fetcher_name=self.fetcher_name,
                started_at=datetime.now(UTC),
                status="running",
                triggered_by="schedule",
            )
            session.add(run)
            await session.commit()
            return run.id

    async def finalized(self, run_id: uuid.UUID) -> FetcherRun:
        async with self._factory() as session:
            run = await session.get(FetcherRun, run_id)
            assert run is not None
            return run


@pytest.fixture
async def runs(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[_Runs]:
    monkeypatch.setattr(
        base_fetcher_module, "async_session_factory", real_session_factory
    )
    created = _Runs(real_session_factory)
    try:
        yield created
    finally:
        await delete_fetcher_rows(real_session_factory, [created.fetcher_name])


def _outcome(run: FetcherRun) -> Outcome:
    return (
        run.status,
        run.items_succeeded,
        run.items_created,
        run.items_updated,
        run.items_failed,
    )


async def _run(
    runs: _Runs,
    fetcher: DetectGitProductReleases | None = None,
    config: FetcherRunConfig = _RUN_CONFIG,
) -> FetcherRun:
    """One complete `run()` that returns normally; the finalized row."""
    run_id = await runs.start()
    await (fetcher or DetectGitProductReleases()).run(run_id=run_id, config=config)
    return await runs.finalized(run_id)


async def _run_failing(
    runs: _Runs, error: type[BaseException]
) -> tuple[BaseException, FetcherRun]:
    run_id = await runs.start()
    with pytest.raises(error) as raised:
        await DetectGitProductReleases().run(run_id=run_id, config=_RUN_CONFIG)
    return raised.value, await runs.finalized(run_id)


def _soft_limit_message(processed: int) -> str:
    return (
        "Execution reached the soft time limit (hard limit for this run: "
        f"3600s; {processed} items processed). Review FetcherConfig.run_timeout "
        f"for future runs of fetcher '{NAME}'."
    )


# ---------------------------------------------------------------------------
# Class contract, registration, bootstrap, schedule, and roster
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestRegistration:
    def test_properties_match_the_specification(self) -> None:
        assert DetectGitProductReleases.name == NAME
        assert DetectGitProductReleases.description == DESCRIPTION
        assert DetectGitProductReleases.default_schedule == SCHEDULE
        assert DetectGitProductReleases.participates_in_catch_up is True
        assert DetectGitProductReleases.queue is None
        assert DetectGitProductReleases.Settings is None
        assert DetectGitProductReleases.default_request_delay == 0
        assert DetectGitProductReleases.http_client_options == {"timeout": TIMEOUT}

    def test_read_timeout_is_120_seconds_and_the_others_10(self) -> None:
        timeout = DetectGitProductReleases.http_client_options["timeout"]

        assert (timeout.connect, timeout.read, timeout.write, timeout.pool) == (
            10.0,
            120.0,
            10.0,
            10.0,
        )

    def test_class_name_is_derived_from_the_fetcher_name(self) -> None:
        derived = "".join(part.capitalize() for part in NAME.split("_"))

        assert derived == DetectGitProductReleases.__name__

    def test_execute_and_catch_up_are_custom_overrides(self) -> None:
        assert "execute" in DetectGitProductReleases.__dict__
        assert "catch_up" in DetectGitProductReleases.__dict__
        assert DetectGitProductReleases.catch_up is not BaseFetcher.catch_up

    def test_discovery_registers_the_fetcher(self) -> None:
        discovery = APP_ROOT / "services" / "fetcher_discovery.py"

        assert detector.__name__ in imported_modules(discovery, "app.services")
        assert FETCHER_REGISTRY[NAME] is DetectGitProductReleases

    def test_fetcher_participates_in_catch_up(self) -> None:
        assert get_catch_up_fetchers()[NAME] is DetectGitProductReleases

    async def test_http_client_is_created_lazily_with_the_read_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The real shared factory: `self.http_client` carries the
        fetcher's timeout override (no request is sent)."""
        monkeypatch.setattr(
            base_fetcher_module, "create_http_client", _REAL_CREATE_HTTP_CLIENT
        )
        fetcher = DetectGitProductReleases()
        assert fetcher._http_client is None

        client = fetcher.http_client
        try:
            assert fetcher.http_client is client
            assert client.timeout == TIMEOUT
        finally:
            await fetcher._teardown_http_client()

        assert client.is_closed
        assert fetcher._http_client is None


@pytest.mark.integration
class TestBootstrapAndSchedule:
    async def test_bootstrap_creates_the_enabled_fetcher_config(
        self, db_session: AsyncSession
    ) -> None:
        assert await db_session.get(FetcherConfig, NAME) is None

        await bootstrap_fetcher_configs(db_session)

        config = await db_session.get(FetcherConfig, NAME)
        assert config is not None
        assert config.enabled is True
        assert config.schedule_override is None
        assert config.request_delay == 0
        assert config.custom_settings == {}

    async def test_reconciliation_writes_the_daily_entry_on_default_routing(
        self, db_session: AsyncSession, celery_test_app: Celery
    ) -> None:
        await bootstrap_fetcher_configs(db_session)
        config = await db_session.get(FetcherConfig, NAME)
        assert config is not None
        assert config.run_timeout == 3600

        await reconcile_beat_schedule(db_session, celery_test_app)

        key = RedBeatSchedulerEntry.generate_key(celery_test_app, NAME)
        entry = RedBeatSchedulerEntry.from_key(key, app=celery_test_app)
        assert entry.task == "run_fetcher"
        assert entry.args == []
        assert entry.kwargs == {"fetcher_name": NAME, "triggered_by": "schedule"}
        # 30 4 * * *
        assert entry.schedule.minute == {30}
        assert entry.schedule.hour == {4}
        assert entry.schedule.day_of_month == set(range(1, 32))
        assert entry.schedule.month_of_year == set(range(1, 13))
        assert entry.schedule.day_of_week == set(range(7))
        # max(5, 3600) and max(1, floor(3600 * 0.95)); a daily schedule
        # expires after 86400 - 60 seconds; no queue.
        assert entry.options == {
            "time_limit": 3600,
            "soft_time_limit": 3420,
            "expires": 86340,
        }


@pytest.mark.integration
class TestCatchUpDispatch:
    async def test_convergence_publishes_the_catch_up_on_default_routing(
        self,
        real_session_factory: async_sessionmaker[AsyncSession],
        publication: Publish,
    ) -> None:
        """A missing Ticket still publishes the complete roster; the
        detector receives exactly one `run_catch_up` with no queue."""
        ticket_id = uuid.uuid7()

        await run_ticket_convergence(
            ticket_id=ticket_id, session_factory=real_session_factory
        )

        mine = [
            call
            for call in publication.calls
            if call["task_name"] == RUN_CATCH_UP
            and call["kwargs"]["fetcher_name"] == NAME
        ]
        assert mine == [
            {
                "task_name": RUN_CATCH_UP,
                "kwargs": {"fetcher_name": NAME, "ticket_id": str(ticket_id)},
                "queue": None,
            }
        ]

    async def test_package_addition_does_not_dispatch_it(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        system_setting_factory: Callable[..., Awaitable[SystemSetting]],
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A package addition creating a new Git and a new IBS track,
        committed by its owner: its post-commit callbacks publish only the
        Git track release and IBS request catch-ups, never this detector
        (Catch-Up: the nightly run observes the new occurrence)."""
        monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)
        await system_setting_factory(key="default_cvss_version", value=DEFAULT_VERSION)
        ticket = await cveless(ticket_factory)
        git_product, ibs_product = (
            await catalog_product(db_session),
            await catalog_product(db_session),
        )
        await publish(db_session, git_product, ibs_product)
        smelt = PackageSmelt.ok(
            codestream(GIT_REF, "SLFO", git_product.cpe),
            codestream(IBS_REF, "IBS", ibs_product.cpe),
        )

        await add(db_session, ticket.id, PKG, smelt)
        await db_session.commit()
        for callback in detach_post_commit_callbacks(db_session):
            await callback()

        assert by_fetcher(publication.calls) == [
            git_track_catch_up(ticket.id),
            request_catch_up(ticket.id),
        ]
        assert NAME not in repr(publication.calls)


# ---------------------------------------------------------------------------
# run() outcomes: exact FetcherRun status and counters
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestRunOutcomes:
    async def test_updated_only_is_success(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        first, second = await _seeded(world, 2)
        _serve(server, first, second)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        assert (run.error_message, run.error_detail) == (None, None)
        assert logged(logs, RUN_COMPLETED) == [run_completed(selected=2, updated=2)]
        for occurrence in (first, second):
            assert await released_at(world, occurrence) == ISSUED_AT
            assert await released_events(world, occurrence.ticket_id) == [
                released_event(occurrence, ADVISORY_ID, ISSUED_Z)
            ]

    async def test_shipped_build_is_succeeded_and_updated(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        advisory_occurrence, build_occurrence = await _shipped_world(world, server)

        run = await _run(runs)

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        assert await release_evidence(world, advisory_occurrence) == "advisory"
        assert await release_evidence(world, build_occurrence) == "shipped_build"

    async def test_no_evidence_is_success_without_update(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        (occurrence,) = await _seeded(world)
        server.add(
            SERVER,
            updateinfo=updates(security(ADVISORY_ID, OTHER_CVE)),
            primary=ships(),
        )

        run = await _run(runs)

        assert _outcome(run) == ("success", 1, 0, 0, 0)
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_concurrent_already_released_is_succeeded_not_updated(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        _after_advisory(monkeypatch, _released_concurrently(world, occurrence))

        run = await _run(runs)

        assert _outcome(run) == ("success", 1, 0, 0, 0)
        assert await released_at(world, occurrence) == WINNER_AT
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_stale_scope_is_succeeded(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        _after_advisory(
            monkeypatch, _leaves(world, occurrence.ticket_id, TicketStatus.IGNORED)
        )

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("success", 1, 0, 0, 0)
        assert logged(logs, OCCURRENCE_STALE) == [
            occurrence_stale(occurrence, "ticket_not_operable")
        ]
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_failed_only_is_a_normal_return_failure(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        (occurrence,) = await _seeded(world)
        server.fail(SERVER, 403)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("failure", 0, 0, 0, 1)
        assert run.error_message == "All 1 items failed"
        assert (run.error_detail, run.error_traceback) == (None, None)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(occurrence, SERVER, "http_status")
        ]
        assert await release_evidence(world, occurrence) is None

    async def test_mixed_outcomes_are_partial(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        """One updated, one without evidence, and one failed occurrence;
        nothing is ever created."""
        updated, no_evidence = await _seeded(world, 2)
        (failed,) = await _seeded(world, current=(BCI,))
        _serve(server, updated)
        server.fail(BCI, 403)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("partial", 2, 0, 1, 1)
        assert run.error_message is None
        assert logged(logs, RUN_COMPLETED) == [
            run_completed(selected=3, updated=1, no_op=1, failed=1)
        ]
        assert await released_at(world, updated) == ISSUED_AT
        assert await release_evidence(world, no_evidence) is None
        assert await release_evidence(world, failed) is None

    async def test_empty_run_is_success_with_zero_counters(
        self,
        runs: _Runs,
        server: ProductServer,
        units: UnitSessions,
    ) -> None:
        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("success", 0, 0, 0, 0)
        assert (run.error_message, run.error_detail) == (None, None)
        assert server.requests == []
        assert units.sessions == []
        assert logged(logs, RUN_COMPLETED) == [run_completed()]

    async def test_shared_repository_failure_counts_each_occurrence_once(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        occurrences = await _seeded(world, 3)
        server.fail(SERVER, 403)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("failure", 0, 0, 0, 3)
        assert run.error_message == "All 3 items failed"
        assert [str(r.url) for r in server.requests] == [server.repomd_url(SERVER)]
        assert logged(logs, REPOSITORY_FAILED) == [
            repository_failed(SERVER, "updateinfo", 3, "http_status", 403)
        ]
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(o, SERVER, "http_status") for o in occurrences
        ]


# ---------------------------------------------------------------------------
# Per-unit finalizer (testing-strategy.md, Fetcher Outcome and Effect
# Accounting: the release-detector exception)
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestPerUnitFinalizer:
    async def test_commit_exception_fails_the_run_without_a_unit_metric(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        units: UnitSessions,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The second unit's commit fails: the run fails with the first
        unit's success and update preserved, no terminal or update metric
        for the second, nothing published for it, and the third never
        processed."""
        first, second, third = await _seeded(world, 3)
        _serve(server, first, second, third)
        registered = register_after_release(monkeypatch)
        error = OperationalError("COMMIT", None, Exception("fictional reset"))
        units.failing_commit = (1, error)

        with capture_logs() as logs:
            raised, run = await _run_failing(runs, OperationalError)

        assert raised is error
        assert _outcome(run) == ("failure", 1, 0, 1, 0)
        assert run.error_message == "Unexpected error"
        assert len(units.sessions) == 2
        assert logged(logs, OCCURRENCE_FAILED) == []
        assert logged(logs, RUN_COMPLETED) == []
        assert registered == [first.ticket_id, second.ticket_id]
        assert published(publication.calls) == [first.ticket_id]
        assert await released_at(world, first) == ISSUED_AT
        assert await release_evidence(world, second) is None
        assert await release_evidence(world, third) is None

    @pytest.mark.parametrize(
        ("make_error", "message"),
        [
            pytest.param(
                lambda: RuntimeError("fictional bug"),
                "Unexpected error",
                id="programming-error",
            ),
            pytest.param(
                SoftTimeLimitExceeded, _soft_limit_message(1), id="soft-time-limit"
            ),
        ],
    )
    async def test_non_operational_drain_exception_keeps_committed_metrics(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        units: UnitSessions,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
        make_error: Callable[[], BaseException],
        message: str,
    ) -> None:
        """After the first committed release, its convergence publication
        raises: the run fails with that unit's success and update metrics
        and `items_failed` unchanged; the release stays committed and the
        second occurrence is not processed."""
        first, second = await _seeded(world, 2)
        _serve(server, first, second)
        register_after_release(monkeypatch)
        error = make_error()
        publication.error = error

        with capture_logs() as logs:
            raised, run = await _run_failing(runs, type(error))

        assert raised is error
        assert _outcome(run) == ("failure", 1, 0, 1, 0)
        assert run.error_message == message
        assert published(publication.calls) == [first.ticket_id]
        assert len(units.sessions) == 1
        assert logged(logs, OCCURRENCE_FAILED) == []
        assert await released_events(world, first.ticket_id) == [
            released_event(first, ADVISORY_ID, ISSUED_Z)
        ]
        assert await release_evidence(world, second) is None

    async def test_broker_operational_error_is_absorbed(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        first, second = await _seeded(world, 2)
        _serve(server, first, second)
        register_after_release(monkeypatch)
        publication.error = KombuOperationalError(BROKER_FAILURE)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        assert run.error_message is None
        assert published(publication.calls) == [first.ticket_id, second.ticket_id]
        assert [e for e in logs if e["log_level"] == "error"] == [
            publication_failed(first.ticket_id),
            publication_failed(second.ticket_id),
        ]
        assert SECRET not in repr(logs)
        assert "broker.example.test" not in repr(logs)
        assert await released_at(world, first) == ISSUED_AT
        assert await released_at(world, second) == ISSUED_AT


# ---------------------------------------------------------------------------
# Whole-run errors and sanitization
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestRunErrors:
    @pytest.mark.parametrize(
        "make_error",
        [
            pytest.param(
                lambda: OperationalError("SELECT", None, Exception("outage")),
                id="operational",
            ),
            pytest.param(
                lambda: DBAPIError("SELECT", None, Exception("outage")), id="dbapi"
            ),
        ],
    )
    async def test_enumeration_failure_is_a_sanitized_fetcher_error(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        clients: _Clients,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
        make_error: Callable[[], Exception],
    ) -> None:
        (occurrence,) = await _seeded(world)
        error = make_error()

        async def failing(db: AsyncSession, **kwargs: Any) -> Any:
            raise error

        monkeypatch.setattr(detector, "load_git_product_release_candidates", failing)

        with capture_logs() as logs:
            raised, run = await _run_failing(runs, FetcherError)

        assert str(raised) == ENUMERATION_FAILED
        assert raised.__cause__ is error
        assert _outcome(run) == ("failure", 0, 0, 0, 0)
        assert run.error_message == ENUMERATION_FAILED
        assert clients.calls == []
        assert units.sessions == []
        assert logged(logs, RUN_COMPLETED) == []
        assert await release_evidence(world, occurrence) is None

    async def test_soft_time_limit_in_the_build_stage_keeps_earlier_evidence(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        """The advisory stage records `advisory` for the Server occurrence;
        the build stage records `shipped_build` for the first Product in
        CPE order, then the `primary` artifact request of the second
        Product reaches the soft time limit: the run fails with the
        enriched message counting both processed occurrences, and their
        evidence stays committed."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        advisory_occurrence = await _git(
            seed, ticket, await seed.product(current=[SERVER])
        )
        bci_product = await seed.product(current=[BCI])
        micro_product = await seed.product(current=[MICRO])
        by_cpe = {
            bci_product.cpe: (await _git(seed, ticket, bci_product), BCI),
            micro_product.cpe: (await _git(seed, ticket, micro_product), MICRO),
        }
        await seed.commit()
        (earlier, _), (later, later_repo) = (by_cpe[cpe] for cpe in sorted(by_cpe))
        assert advisory_occurrence.cve_id is not None
        server.add(
            SERVER,
            updateinfo=updates(security(ADVISORY_ID, advisory_occurrence.cve_id)),
        )
        server.add(BCI, primary=ships(build()))
        server.add(MICRO, primary=ships(build()))

        def interrupt(_: httpx.Request) -> httpx.Response:
            raise SoftTimeLimitExceeded()

        server.script(server.artifact_url(later_repo, "primary"), interrupt)

        with capture_logs() as logs:
            raised, run = await _run_failing(runs, SoftTimeLimitExceeded)

        assert isinstance(raised, SoftTimeLimitExceeded)
        assert _outcome(run) == ("failure", 2, 0, 2, 0)
        assert run.error_message == _soft_limit_message(2)
        assert logged(logs, OCCURRENCE_FAILED) == []
        assert logged(logs, RUN_COMPLETED) == []
        assert await release_evidence(world, advisory_occurrence) == "advisory"
        assert await release_evidence(world, earlier) == "shipped_build"
        assert await release_evidence(world, later) is None
        assert await events_of(world, ticket.id) == [
            released_event(advisory_occurrence, ADVISORY_ID, ISSUED_Z),
            released_event(earlier, ADVISORY_ID, None),
        ]

    async def test_failed_repository_leaves_no_raw_data_in_public_fields(
        self, world: ReleaseWorld, runs: _Runs, server: ProductServer
    ) -> None:
        """A transport error carrying a credential-bearing URL: the public
        message is the bounded all-failed message and no log echoes it."""
        await _seeded(world)

        def refuse(_: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"{INTERNAL_URL} refused")

        server.script(server.repomd_url(SERVER), refuse)

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("failure", 0, 0, 0, 1)
        assert run.error_message == "All 1 items failed"
        assert run.error_detail is None
        assert SECRET not in repr(logs)
        assert "download.internal.example.test" not in repr(logs)


# ---------------------------------------------------------------------------
# Request delay (Fetcher: Request Delay); the placement of each wait inside
# one examination is covered by `test_git_product_repositories.py`
# ---------------------------------------------------------------------------


def _recorded_sleeps(
    monkeypatch: pytest.MonkeyPatch, events: list[str] | None = None
) -> list[float]:
    """Replace the `asyncio.sleep` of `RequestSpacer`'s module by a
    recorder; when `events` is set, also append `"sleep"` to it."""
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        sleeps.append(delay)
        if events is not None:
            events.append("sleep")

    monkeypatch.setattr(
        download, "asyncio", SimpleNamespace(Lock=asyncio.Lock, sleep=sleep)
    )
    return sleeps


def _delayed(delay: float) -> FetcherRunConfig:
    return FetcherRunConfig(
        hard_time_limit_seconds=3600, request_delay=delay, custom_settings={}
    )


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestRequestDelay:
    @pytest.mark.parametrize(
        ("configured", "expected"), [(0.0, []), (0.5, [0.5] * 6)], ids=["0", "0.5"]
    )
    async def test_run_waits_its_snapshot_delay_before_every_later_request(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
        configured: float,
        expected: list[float],
    ) -> None:
        """The run snapshot's `request_delay`, not the class value,
        precedes every request but the first: `repomd.xml`, the artifact,
        its redirect, the changed `repomd.xml`, and the requests of the
        consistency restart."""
        (occurrence,) = await _seeded(world)
        assert occurrence.cve_id is not None
        server.add(
            SERVER, updateinfo=updates(security("SUSE-FLES-1", occurrence.cve_id))
        )
        first = server.repomd(SERVER)
        server.add(SERVER, updateinfo=updates(security(ADVISORY_ID, occurrence.cve_id)))
        second = server.repomd(SERVER)
        server.script(
            server.repomd_url(SERVER),
            lambda _: xml_response(first),
            lambda _: xml_response(second),
        )
        sleeps = _recorded_sleeps(monkeypatch)
        monkeypatch.setattr(DetectGitProductReleases, "default_request_delay", 9.0)

        run = await _run(runs, config=_delayed(configured))

        assert _outcome(run) == ("success", 1, 0, 1, 0)
        # R1, artifact, redirect, R2 (changed), artifact, redirect, R2.
        assert len(server.requests) == 7
        assert sleeps == expected
        assert await released_events(world, occurrence.ticket_id) == [
            released_event(occurrence, ADVISORY_ID, ISSUED_Z)
        ]

    async def test_package_header_requests_and_their_redirect_are_spaced(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A `shipped_changelog` run: the advisory-stage `repomd.xml`, the
        build-stage `primary` (R1, artifact, redirect, R2), and the
        package header request and its redirect; every request but the
        first waits. The evidence is an update of the run."""
        (occurrence,) = await _seeded(world, current=(BCI,))
        assert occurrence.cve_id is not None
        server.ship(BCI, {build(): [f"- Fix {occurrence.cve_id} (bsc#1)."]})
        sleeps = _recorded_sleeps(monkeypatch)

        run = await _run(runs, config=_delayed(0.5))

        assert _outcome(run) == ("success", 1, 0, 1, 0)
        assert await release_evidence(world, occurrence) == "shipped_changelog"
        assert len(server.requests) == 7
        assert server.header_requests() == 1
        assert sleeps == [0.5] * 6

    async def test_catch_up_waits_the_class_default_delay(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Catch-up has no run snapshot: the class `default_request_delay`
        (0 in production, patched here) separates its requests."""
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        sleeps = _recorded_sleeps(monkeypatch)
        monkeypatch.setattr(DetectGitProductReleases, "default_request_delay", 0.25)

        await DetectGitProductReleases().catch_up(
            str(occurrence.ticket_id), await world.open_session()
        )

        assert len(server.requests) == 4
        assert sleeps == [0.25] * 3
        assert await released_at(world, occurrence) == ISSUED_AT

    async def test_catch_up_with_the_zero_class_delay_never_waits(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        sleeps = _recorded_sleeps(monkeypatch)

        await DetectGitProductReleases().catch_up(
            str(occurrence.ticket_id), await world.open_session()
        )

        assert len(server.requests) == 4
        assert sleeps == []
        assert await released_at(world, occurrence) == ISSUED_AT

    async def test_no_wait_or_request_while_a_unit_is_open(
        self,
        world: ReleaseWorld,
        runs: _Runs,
        server: ProductServer,
        clients: _Clients,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An advisory-stage unit, then the build stage's `primary`
        requests, then its unit: every wait and request falls outside the
        open-to-close span of a unit, and the build stage's waits follow
        the close of the advisory-stage unit."""
        await _shipped_world(world, server)
        events: list[str] = []
        clients.events = events
        units.events = events
        _recorded_sleeps(monkeypatch, events)

        run = await _run(runs, config=_delayed(0.5))

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        inside = False
        for event in events:
            if event == "unit":
                inside = True
            elif event == "close":
                inside = False
            else:
                assert not inside or event == "commit", events
        assert events.count("unit") == 2
        first_close = events.index("close")
        between = events[first_close + 1 : events.index("unit", first_close)]
        assert "sleep" in between
        assert "http" in between


# ---------------------------------------------------------------------------
# catch_up()
# ---------------------------------------------------------------------------


SilentBuild = Callable[[ReleaseWorld], Awaitable[str]]


async def _missing(world: ReleaseWorld) -> str:
    return str(uuid.uuid4())


def _in_status(status: TicketStatus) -> SilentBuild:
    async def build_ticket(world: ReleaseWorld) -> str:
        (occurrence,) = await _seeded(world, status=status)
        return str(occurrence.ticket_id)

    return build_ticket


async def _cveless(world: ReleaseWorld) -> str:
    seed = Seed(world.session, world)
    ticket = await seed.ticket(with_cve=False)
    await _git(seed, ticket, await seed.product(current=[SERVER]))
    await seed.commit()
    return str(ticket.id)


async def _empty_tree(world: ReleaseWorld) -> str:
    seed = Seed(world.session, world)
    ticket = await seed.ticket()
    await seed.commit()
    return str(ticket.id)


async def _ibs_only(world: ReleaseWorld) -> str:
    seed = Seed(world.session, world)
    ticket = await seed.ticket()
    await seed.occurrence(ticket, await seed.product(current=[SERVER]))
    await seed.commit()
    return str(ticket.id)


async def _all_released(world: ReleaseWorld) -> str:
    seed = Seed(world.session, world)
    ticket = await seed.ticket()
    await seed.occurrence(
        ticket,
        await seed.product(current=[SERVER]),
        workflow=WorkflowType.GIT,
        reference=GIT_REFERENCE,
        release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
    )
    await seed.commit()
    return str(ticket.id)


_SILENT_CASES = [
    pytest.param(_missing, id="missing-ticket"),
    pytest.param(_cveless, id="ticket-without-cve"),
    pytest.param(_in_status(TicketStatus.RESOLVED), id="resolved"),
    pytest.param(_in_status(TicketStatus.IGNORED), id="ignored"),
    pytest.param(_in_status(TicketStatus.DUPLICATED), id="duplicated"),
    pytest.param(_empty_tree, id="no-packages"),
    pytest.param(_ibs_only, id="no-git-occurrence"),
    pytest.param(_all_released, id="all-released"),
]


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestCatchUp:
    @pytest.mark.parametrize("build_ticket", _SILENT_CASES)
    async def test_silent_return_performs_no_http_log_or_write(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        clients: _Clients,
        units: UnitSessions,
        build_ticket: SilentBuild,
    ) -> None:
        ticket_id = await build_ticket(world)
        session = await world.open_session()
        fetcher = DetectGitProductReleases()

        with capture_logs() as logs, SessionStatementRecorder(session) as recorder:
            await fetcher.catch_up(ticket_id, session)

        assert logs == []
        assert clients.calls == []
        assert fetcher._http_client is None
        assert server.requests == []
        assert units.sessions == []
        assert len(recorder.statements) == 1
        assert recorder.writes() == []
        assert recorder.row_locks() == []
        assert not session.in_transaction()

    async def test_passed_session_only_reads_and_the_release_is_committed(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        units: UnitSessions,
        metric_helpers: dict[str, Mock],
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        session = await world.open_session()

        with capture_logs() as logs, SessionStatementRecorder(session) as recorder:
            await DetectGitProductReleases().catch_up(
                str(occurrence.ticket_id), session
            )

        assert recorder.statements
        assert recorder.writes() == []
        assert recorder.row_locks() == []
        assert not session.in_transaction()
        assert not session.new
        assert not session.dirty
        assert not session.deleted
        assert len(units.sessions) == 1
        assert units.sessions[0] is not session
        assert logs == [run_completed(selected=1, updated=1)]
        # Visible from an independent session after catch-up returned.
        assert await released_at(world, occurrence) == ISSUED_AT
        assert await released_events(world, occurrence.ticket_id) == [
            released_event(occurrence, ADVISORY_ID, ISSUED_Z)
        ]
        for spy in metric_helpers.values():
            spy.assert_not_called()

    async def test_only_the_tickets_occurrences_are_processed(
        self, world: ReleaseWorld, server: ProductServer
    ) -> None:
        mine, other = await _seeded(world, 2)
        _serve(server, mine, other)

        await DetectGitProductReleases().catch_up(
            str(mine.ticket_id), await world.open_session()
        )

        assert await released_at(world, mine) == ISSUED_AT
        assert await release_evidence(world, other) is None
        assert await events_of(world, other.ticket_id) == []

    async def test_advisory_predating_the_ticket_keeps_its_issued_time(
        self, world: ReleaseWorld, server: ProductServer
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence, issued=1_000_000_000)
        old = datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC)
        probe = await world.probe()
        created_at = (
            await probe.execute(
                select(Ticket.created_at).where(Ticket.id == occurrence.ticket_id)
            )
        ).scalar_one()
        await probe.rollback()
        assert created_at > old

        await DetectGitProductReleases().catch_up(
            str(occurrence.ticket_id), await world.open_session()
        )

        assert await released_at(world, occurrence) == old
        assert await released_events(world, occurrence.ticket_id) == [
            released_event(occurrence, ADVISORY_ID, "2001-09-09T01:46:40Z")
        ]

    async def test_partial_failure_returns_and_logs_with_the_task_id(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        metric_helpers: dict[str, Mock],
    ) -> None:
        """One released and one failed occurrence of one Ticket: normal
        return; the failed one is logged at WARNING with the Ticket,
        fetcher, occurrence, repository, bounded cause, and the task-bound
        `celery_task_id`."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        released = await _git(seed, ticket, await seed.product(current=[SERVER]))
        failed = await _git(seed, ticket, await seed.product(current=[BCI]))
        await seed.commit()
        _serve(server, released)
        server.fail(BCI, 403)
        celery_task_id = str(uuid.uuid4())
        bind_contextvars(celery_task_id=celery_task_id)
        try:
            with capture_logs(processors=[merge_contextvars]) as logs:
                await DetectGitProductReleases().catch_up(
                    str(ticket.id), await world.open_session()
                )
        finally:
            unbind_contextvars("celery_task_id")

        assert logged(logs, OCCURRENCE_FAILED) == [
            {
                **occurrence_failed(failed, BCI, "http_status"),
                "celery_task_id": celery_task_id,
            }
        ]
        assert await released_at(world, released) == ISSUED_AT
        assert await release_evidence(world, failed) is None
        for spy in metric_helpers.values():
            spy.assert_not_called()

    async def test_all_failed_raises_the_sanitized_fetcher_error(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        units: UnitSessions,
        metric_helpers: dict[str, Mock],
    ) -> None:
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        occurrences = sorted(
            [
                await _git(seed, ticket, await seed.product(current=[SERVER])),
                await _git(seed, ticket, await seed.product(current=[BCI])),
            ],
            key=lambda occurrence: occurrence.id,
        )
        await seed.commit()
        server.fail(SERVER, 403)
        server.fail(BCI, 403)

        with capture_logs() as logs, pytest.raises(FetcherError) as raised:
            await DetectGitProductReleases().catch_up(
                str(ticket.id), await world.open_session()
            )

        assert str(raised.value) == "All 2 Git Product release occurrences failed"
        assert raised.value.__cause__ is None
        assert not is_retryable_condition(raised.value)
        assert len(logged(logs, OCCURRENCE_FAILED)) == 2
        assert logged(logs, RUN_COMPLETED) == [run_completed(selected=2, failed=2)]
        assert units.sessions == []
        for occurrence in occurrences:
            assert await release_evidence(world, occurrence) is None
        for spy in metric_helpers.values():
            spy.assert_not_called()

    @pytest.mark.parametrize(
        "status", [TicketStatus.IGNORED, TicketStatus.DUPLICATED], ids=str
    )
    async def test_ticket_leaving_the_active_states_is_a_stale_no_op(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        monkeypatch: pytest.MonkeyPatch,
        status: TicketStatus,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)
        _after_advisory(monkeypatch, _leaves(world, occurrence.ticket_id, status))

        with capture_logs() as logs:
            await DetectGitProductReleases().catch_up(
                str(occurrence.ticket_id), await world.open_session()
            )

        assert logs == [
            occurrence_stale(occurrence, "ticket_not_operable"),
            run_completed(selected=1, no_op=1),
        ]
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []


# ---------------------------------------------------------------------------
# run_catch_up composition
# ---------------------------------------------------------------------------


@dataclass
class _CatchUpTask:
    factory: async_sessionmaker[AsyncSession]
    engine: FakeEngine


@pytest.fixture
async def catch_up_task(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[_CatchUpTask]:
    """Route `run_catch_up_async()` to the test database with a fake
    engine and the committed enabled `FetcherConfig` of the fetcher."""
    created = _CatchUpTask(real_session_factory, FakeEngine())
    monkeypatch.setattr(fetchers, "async_session_factory", real_session_factory)
    monkeypatch.setattr(fetchers, "engine", created.engine)
    await seed_fetcher_config(real_session_factory, NAME, enabled=True)
    try:
        yield created
    finally:
        await delete_fetcher_rows(real_session_factory, [NAME])


@pytest.mark.integration
@pytest.mark.usefixtures("units")
class TestRunCatchUpAsync:
    async def test_success_releases_and_closes_the_client(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        clients: _Clients,
        catch_up_task: _CatchUpTask,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _serve(server, occurrence)

        with capture_logs() as logs:
            await fetchers.run_catch_up_async(NAME, str(occurrence.ticket_id))

        assert [e for e in logs if e["log_level"] == "error"] == []
        assert await released_at(world, occurrence) == ISSUED_AT
        [client] = clients.created
        assert client.is_closed
        catch_up_task.engine.dispose.assert_awaited_once_with()
        assert await fetcher_run_count(catch_up_task.factory, NAME) == 0

    async def test_all_failed_propagates_as_non_retryable(
        self,
        world: ReleaseWorld,
        server: ProductServer,
        clients: _Clients,
        catch_up_task: _CatchUpTask,
    ) -> None:
        (occurrence,) = await _seeded(world)
        server.fail(SERVER, 403)

        with pytest.raises(FetcherError) as raised:
            await fetchers.run_catch_up_async(NAME, str(occurrence.ticket_id))

        assert str(raised.value) == "All 1 Git Product release occurrences failed"
        assert not is_retryable_condition(raised.value)
        [client] = clients.created
        assert client.is_closed
        catch_up_task.engine.dispose.assert_awaited_once_with()
        assert await fetcher_run_count(catch_up_task.factory, NAME) == 0
        assert await release_evidence(world, occurrence) is None
