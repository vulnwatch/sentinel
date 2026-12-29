"""Tests for the `detect_git_track_releases` fetcher
(backend/app/services/packages/detect_git_track_releases.py): class
contract and registration, `run()` metrics and run statuses over the real
`BaseFetcher.run()`, the token guard, HTTP 401, a failed selection,
signals, the request delay, and `catch_up()`.

Owning specifications:

- docs/features/packages/git-track-release-detection.md (Triggers;
  Fetcher: detect_git_track_releases: Properties, Execution, Error
  Handling, Metrics, Structured Logs; Testing Requirements 12 (the run and
  `catch_up()`), 14, and 17).
- docs/features/platform/fetcher-infrastructure.md (Per-Ticket Catch-Up:
  Interface contract; Request Delay).
- docs/features/platform/testing-strategy.md (Fetcher Outcome and Effect
  Accounting).

The reconciliation itself is covered by `test_git_track_release*.py`; this
module reuses their helpers from `tests/support/git_track_release.py`.
`base_fetcher.create_http_client` is replaced by a recorder that returns a
client of `FakeGit`; the reconciliation's `async_session_factory` by
`UnitSessions` over `real_session_factory`. The `run()` tests also redirect
`base_fetcher`'s session factory and own committed `FetcherConfig` and
`FetcherRun` rows under a test-only name (deleted at teardown). Each
pytest-xdist worker owns its database, so the unrestricted periodic
selection sees only the rows a test committed. All data is fictional.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final
from unittest.mock import Mock

import httpx
import pytest
from celery.exceptions import SoftTimeLimitExceeded
from pydantic import SecretStr
from sqlalchemy import update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

import app.services.base_fetcher as base_fetcher_module
import app.services.fetcher_discovery  # noqa: F401
from app.config import settings
from app.core.enums import DeliveryStatus, PackageStatus, TicketStatus, WorkflowType
from app.models.fetcher_config import FetcherConfig
from app.models.fetcher_run import FetcherRun
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service, task_publication
from app.services.base_fetcher import (
    FETCHER_REGISTRY,
    BaseFetcher,
    FetcherError,
    FetcherRunConfig,
    get_catch_up_fetchers,
)
from app.services.packages import detect_git_track_releases as detector
from app.services.packages import git_track_release
from app.services.packages.detect_git_track_releases import DetectGitTrackReleases
from app.services.packages.git_track_release import GitTrackSnapshot
from app.services.packages.suse_git_client import API_URL, SuseGitUnauthorizedError
from tests.support.cve_catch_up import delete_fetcher_rows
from tests.support.git_track_release import (
    CODESTREAM_REPO,
    FETCHER,
    OTHER_BRANCH,
    OTHER_CODESTREAM_REPO,
    OTHER_REFERENCE,
    REFERENCE,
    TRACK_FAILED,
    FakeGit,
    GitSeed,
    GitTrack,
    GitWorld,
    TrackState,
    branch_url,
    commit,
    entry,
    entry_url,
    fixes,
    http_status,
    install_settings,
    install_units,
    logged,
    reconcile,
    record_sleeps,
    run_completed,
    track_failed,
    track_state,
)
from tests.support.ibs_product_release import Publish, UnitSessions
from tests.support.suse_git import TEST_TOKEN, smelt
from tests.support.ticket_mutations import EVAL

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]
Outcome = tuple[str, int, int, int, int]
"""`(status, succeeded, created, updated, failed)` of one finalized run."""

NAME: Final = FETCHER
TOKEN_NOT_CONFIGURED: Final = "SUSE_GIT_TOKEN not configured"
UNAUTHORIZED: Final = "SUSE Git rejected the access token"
ENUMERATION_FAILED: Final = "Failed to enumerate Git track release candidates"

CS_COMMIT: Final = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
UNCHANGED: Final = TrackState(
    PackageStatus.ANALYSIS.value, DeliveryStatus.PENDING.value, None
)
FIXED: Final = TrackState(PackageStatus.FIXED.value, DeliveryStatus.RELEASED.value, 1)


def _config(delay: float = 0) -> FetcherRunConfig:
    return FetcherRunConfig(
        hard_time_limit_seconds=3600, request_delay=delay, custom_settings={}
    )


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    install_settings(monkeypatch)


@pytest.fixture(autouse=True)
def publication(monkeypatch: pytest.MonkeyPatch) -> Publish:
    recorder = Publish()
    monkeypatch.setattr(task_publication, "publish_task", recorder)
    return recorder


@pytest.fixture(autouse=True)
def units(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> UnitSessions:
    return install_units(monkeypatch, real_session_factory)


@pytest.fixture
def fake() -> Iterator[FakeGit]:
    created = FakeGit()
    yield created
    assert created.unexpected == []


@dataclass
class _Clients:
    """Substitute for `base_fetcher.create_http_client`: a client of the
    fake, recorded with its arguments."""

    fake: FakeGit
    arguments: list[dict[str, Any]] = field(default_factory=list)
    created: list[httpx.AsyncClient] = field(default_factory=list)

    def __call__(self, **kwargs: Any) -> httpx.AsyncClient:
        self.arguments.append(kwargs)
        client = self.fake.client()
        self.created.append(client)
        return client


@pytest.fixture(autouse=True)
async def clients(
    fake: FakeGit, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[_Clients]:
    recorder = _Clients(fake)
    monkeypatch.setattr(base_fetcher_module, "create_http_client", recorder)
    yield recorder
    for client in recorder.created:
        await client.aclose()


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[GitWorld]:
    created = GitWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


class _Runs:
    """Commits one `running` FetcherRun per `start()` and reads it back."""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory
        self.fetcher_name = f"test_git_track_run_{uuid.uuid4().hex[:12]}"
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


async def _run(runs: _Runs, *, delay: float = 0) -> FetcherRun:
    """One complete `run()` that returns normally; the finalized row."""
    run_id = await runs.start()
    await DetectGitTrackReleases().run(run_id=run_id, config=_config(delay))
    return await runs.finalized(run_id)


async def _run_failing(
    runs: _Runs, error: type[BaseException]
) -> tuple[BaseException, FetcherRun]:
    run_id = await runs.start()
    with pytest.raises(error) as raised:
        await DetectGitTrackReleases().run(run_id=run_id, config=_config())
    return raised.value, await runs.finalized(run_id)


async def _tracks(world: GitWorld, *packages: str, **kwargs: Any) -> list[GitTrack]:
    """One committed track per package name, each below its own Ticket, in
    processing order."""
    seed = GitSeed(world.session, world)
    created = [
        await seed.track(await seed.ticket(), package_name=name, **kwargs)
        for name in packages
    ]
    await seed.commit()
    return sorted(created, key=lambda track: track.package_name)


def _fixed(fake: FakeGit, track: GitTrack, *, lookup: bool = True) -> None:
    fake.observed(*fixes(track.cve, 1), package=track.package_name, lookup=lookup)


def _broken(fake: FakeGit, track: GitTrack, code: int = 500) -> None:
    fake.add(
        entry_url(CODESTREAM_REPO, track.package_name, CS_COMMIT), http_status(code)
    )


def _unconfigure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "suse_git_token", SecretStr(""))


async def _covered_pair(world: GitWorld, fake: FakeGit) -> list[GitTrack]:
    """Two committed tracks of one Ticket and package with the same
    Products, on `REFERENCE` and `OTHER_REFERENCE`: each is a source of the
    other, so one invocation sends two SMELT lookups. Both codestreams
    name the CVE once."""
    seed = GitSeed(world.session, world)
    ticket = await seed.ticket()
    product = await seed.product()
    tracks = [
        await seed.track(ticket, reference, products=[product])
        for reference in (REFERENCE, OTHER_REFERENCE)
    ]
    await seed.commit()
    cve = tracks[0].cve
    fake.observed(*fixes(cve, 1))
    fake.observed(
        *fixes(cve, 1),
        reference=OTHER_REFERENCE,
        codestream_repository=OTHER_CODESTREAM_REPO,
        branch=OTHER_BRANCH,
    )
    return tracks


def _assert_waits_before_the_later_lookup(events: list[str], delay: float) -> None:
    """The later of the two SMELT lookups follows `src.suse.de` requests and
    is immediately preceded by one wait of `delay`."""
    lookups = sorted(
        events.index(f"request:{smelt(reference)}")
        for reference in (REFERENCE, OTHER_REFERENCE)
    )
    later = lookups[1]
    assert any(e.startswith(f"request:{API_URL}/") for e in events[:later]), events
    assert events[later - 1] == f"sleep:{delay}", events


# ---------------------------------------------------------------------------
# Class contract and registration
# ---------------------------------------------------------------------------


class TestRegistration:
    def test_properties_match_the_specification(self) -> None:
        assert DetectGitTrackReleases.name == NAME
        assert DetectGitTrackReleases.description == (
            "Reconcile pull requests, delivery, and fixes of the Git tracks of "
            "active Tickets"
        )
        assert DetectGitTrackReleases.default_schedule == "30 3 * * *"
        assert DetectGitTrackReleases.default_request_delay == 0
        assert DetectGitTrackReleases.participates_in_catch_up is True
        assert DetectGitTrackReleases.Settings is None
        assert DetectGitTrackReleases.queue is None
        assert issubclass(DetectGitTrackReleases, BaseFetcher)

    def test_discovery_registers_the_catch_up_fetcher(self) -> None:
        assert FETCHER_REGISTRY[NAME] is DetectGitTrackReleases
        assert get_catch_up_fetchers()[NAME] is DetectGitTrackReleases


# ---------------------------------------------------------------------------
# run(): metrics and run statuses (Metrics; Fetcher Outcome and Effect
# Accounting)
# ---------------------------------------------------------------------------


class TestRunOutcomes:
    async def test_updated_track_is_success_with_one_update(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _fixed(fake, track)

        run = await _run(runs)

        assert _outcome(run) == ("success", 1, 0, 1, 0)
        assert run.error_message is None
        assert await track_state(world, track) == FIXED

    async def test_created_track_is_success_with_one_creation(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        source = fake.observed(entry("unrelated"), package=track.package_name)
        fake.open_pulls(source, fake.pr(source, 3, head=fixes(track.cve, 1), base=()))

        assert _outcome(await _run(runs)) == ("success", 1, 1, 0, 0)

    async def test_unobservable_and_unchanged_tracks_are_succeeded_only(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        unobservable, unchanged = await _tracks(world, "fictional-a", "fictional-b")
        cs = CS_COMMIT
        fake.lookup(REFERENCE)
        fake.branch(CODESTREAM_REPO, "slfo-1.2", cs)
        fake.absent_entry(CODESTREAM_REPO, unobservable.package_name, cs)
        fake.observed(entry("unrelated"), package=unchanged.package_name, lookup=False)

        assert _outcome(await _run(runs)) == ("success", 2, 0, 0, 0)

    async def test_change_of_only_the_fix_evidence_count_is_succeeded_only(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(
            world,
            "fictional-a",
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )
        seed = GitSeed(world.session, world)
        await seed.row(track, 3, repository="fictional-pool/fictional-a")
        await seed.commit()
        source = fake.observed(*fixes(track.cve, 1), package=track.package_name)
        fake.open_pulls(source, fake.pr(source, 3, head=fixes(track.cve, 1), base=()))

        assert _outcome(await _run(runs)) == ("success", 1, 0, 0, 0)
        assert (await track_state(world, track)).fix_evidence_count == 1

    async def test_stale_track_is_succeeded(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _fixed(fake, track)
        original = git_track_release._apply_locally

        async def resolved(
            db: AsyncSession, snapshot: GitTrackSnapshot, obs: Any
        ) -> Any:
            session = await world.open_session()
            await session.execute(
                update(TicketPackageTrack)
                .where(TicketPackageTrack.id == track.id)
                .values(workflow_type=WorkflowType.IBS.value)
            )
            await session.commit()
            return await original(db, snapshot, obs)

        monkeypatch.setattr(git_track_release, "_apply_locally", resolved)

        assert _outcome(await _run(runs)) == ("success", 1, 0, 0, 0)

    async def test_mixed_outcomes_are_partial(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        fixed, broken = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, fixed)
        _broken(fake, broken)

        assert _outcome(await _run(runs)) == ("partial", 1, 0, 1, 1)

    @pytest.mark.parametrize("no_op", ["unobservable", "unchanged"])
    async def test_no_op_and_failed_tracks_are_partial_without_effects(
        self, world: GitWorld, runs: _Runs, fake: FakeGit, no_op: str
    ) -> None:
        """testing-strategy.md (Fetcher Outcome and Effect Accounting,
        Regression combinations): a succeeded track without an effect and
        a failed one."""
        quiet, broken = await _tracks(world, "fictional-a", "fictional-b")
        if no_op == "unobservable":
            fake.lookup(REFERENCE)
            fake.branch(CODESTREAM_REPO, "slfo-1.2", CS_COMMIT)
            fake.absent_entry(CODESTREAM_REPO, quiet.package_name, CS_COMMIT)
        else:
            fake.observed(entry("unrelated"), package=quiet.package_name)
        _broken(fake, broken)

        run = await _run(runs)

        assert _outcome(run) == ("partial", 1, 0, 0, 1)
        assert run.error_message is None
        assert await track_state(world, quiet) == UNCHANGED
        assert await track_state(world, broken) == UNCHANGED

    async def test_shared_failure_counts_each_track_once_and_all_failed_is_failure(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        tracks = [await seed.track(await seed.ticket()) for _ in range(2)]
        await seed.commit()
        fake.add(smelt(REFERENCE), http_status(503))

        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("failure", 0, 0, 0, 2)
        assert run.error_message == "All 2 items failed"
        assert fake.count(smelt(REFERENCE)) == 1
        assert len(logged(logs, TRACK_FAILED)) == len(tracks)

    async def test_empty_selection_is_success(self, runs: _Runs, fake: FakeGit) -> None:
        with capture_logs() as logs:
            run = await _run(runs)

        assert _outcome(run) == ("success", 0, 0, 0, 0)
        assert fake.requests == []
        assert logged(logs, "git_track_release_run_completed") == [run_completed(0)]

    async def test_concurrent_update_is_failed(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _fixed(fake, track)
        original = git_track_release._apply_locally

        async def concurrent(
            db: AsyncSession, snapshot: GitTrackSnapshot, obs: Any
        ) -> Any:
            session = await world.open_session()
            await session.execute(
                update(TicketPackageTrack)
                .where(TicketPackageTrack.id == track.id)
                .values(delivery_status=DeliveryStatus.IN_PROGRESS.value)
            )
            await session.commit()
            return await original(db, snapshot, obs)

        monkeypatch.setattr(git_track_release, "_apply_locally", concurrent)

        assert _outcome(await _run(runs)) == ("failure", 0, 0, 0, 1)

    async def test_run_closes_its_one_client(
        self, world: GitWorld, runs: _Runs, fake: FakeGit, clients: _Clients
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _fixed(fake, track)

        await _run(runs)

        assert clients.arguments == [{"name": NAME}]
        assert [client.is_closed for client in clients.created] == [True]


# ---------------------------------------------------------------------------
# run(): errors (Execution; Error Handling)
# ---------------------------------------------------------------------------


class TestRunErrors:
    async def test_token_guard_fails_before_any_read_or_request(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        clients: _Clients,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _unconfigure(monkeypatch)
        selection = Mock(side_effect=AssertionError("selection read"))
        monkeypatch.setattr(detector, "select_git_track_ids", selection)

        raised, run = await _run_failing(runs, FetcherError)

        assert str(raised) == TOKEN_NOT_CONFIGURED
        assert _outcome(run) == ("failure", 0, 0, 0, 0)
        assert run.error_message == TOKEN_NOT_CONFIGURED
        selection.assert_not_called()
        assert fake.requests == []
        assert clients.created == []
        assert await track_state(world, track) == UNCHANGED

    async def test_unauthorized_ends_the_run_after_a_committed_track(
        self, world: GitWorld, runs: _Runs, fake: FakeGit
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        _fixed(fake, first)
        _broken(fake, second, 401)

        raised, run = await _run_failing(runs, FetcherError)

        assert str(raised) == UNAUTHORIZED
        assert isinstance(raised.__cause__, SuseGitUnauthorizedError)
        assert _outcome(run) == ("failure", 1, 0, 1, 0)
        assert run.error_message == UNAUTHORIZED
        # BaseFetcher stores `str(__cause__)` as the restricted detail; the
        # client error carries only its bounded category.
        assert run.error_detail == "unauthorized"
        assert run.error_traceback is not None
        assert "SuseGitUnauthorizedError: unauthorized" in run.error_traceback
        assert f"FetcherError: {UNAUTHORIZED}" in run.error_traceback
        rendered = f"{run.error_message} {run.error_detail} {run.error_traceback}"
        assert TEST_TOKEN not in rendered
        assert await track_state(world, first) == FIXED
        assert await track_state(world, third) == UNCHANGED
        assert not any(third.package_name in url for url in fake.urls)

    async def test_failed_selection_is_a_sanitized_fetcher_error(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        await _tracks(world, "fictional-a")
        error = OperationalError("SELECT", None, Exception("fictional"))

        async def failing(*_: Any, **__: Any) -> Any:
            raise error

        monkeypatch.setattr(detector, "select_git_track_ids", failing)

        raised, run = await _run_failing(runs, FetcherError)

        assert str(raised) == ENUMERATION_FAILED
        assert raised.__cause__ is error
        assert _outcome(run) == ("failure", 0, 0, 0, 0)
        assert run.error_message == ENUMERATION_FAILED
        assert fake.requests == []

    async def test_failed_snapshot_is_the_same_fetcher_error(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        await _tracks(world, "fictional-a")

        async def failing(*_: Any) -> Any:
            raise OperationalError("SELECT", None, Exception("fictional"))

        monkeypatch.setattr(git_track_release, "load_git_track_snapshots", failing)

        raised, run = await _run_failing(runs, FetcherError)

        assert str(raised) == ENUMERATION_FAILED
        assert run.error_message == ENUMERATION_FAILED
        assert fake.requests == []

    @pytest.mark.parametrize(
        ("signal", "message"),
        [
            (
                SoftTimeLimitExceeded,
                "Execution reached the soft time limit (hard limit for this run: "
                "3600s; 1 items processed). Review FetcherConfig.run_timeout for "
                f"future runs of fetcher '{NAME}'.",
            ),
            (MemoryError, "Unexpected error"),
        ],
        ids=["soft-limit", "memory"],
    )
    async def test_signal_during_a_track_records_no_failure(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        signal: type[BaseException],
        message: str,
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        original = package_service.set_track_status

        async def signalling(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if kwargs["track_id"] == second.id:
                raise signal()
            return result

        monkeypatch.setattr(package_service, "set_track_status", signalling)

        _, run = await _run_failing(runs, signal)

        assert _outcome(run) == ("failure", 1, 0, 1, 0)
        assert run.error_message == message
        assert await track_state(world, second) == UNCHANGED


# ---------------------------------------------------------------------------
# Request delay (Properties; fetcher-infrastructure.md, Request Delay)
# ---------------------------------------------------------------------------


class TestRequestDelay:
    @pytest.mark.parametrize(
        ("delay", "waits"), [(0.0, False), (0.5, True)], ids=["zero", "0.5"]
    )
    async def test_run_waits_its_snapshot_delay_before_every_later_request(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        delay: float,
        waits: bool,
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        events: list[str] = []
        fake.events = events
        sleeps = record_sleeps(monkeypatch, events)
        monkeypatch.setattr(DetectGitTrackReleases, "default_request_delay", 9.0)

        run = await _run(runs, delay=delay)

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        requests = [e for e in events if e.startswith("request:")]
        assert events[0] == requests[0] == f"request:{smelt(REFERENCE)}"
        assert sleeps == ([delay] * (len(requests) - 1) if waits else [])
        for position, event in enumerate(events):
            if event.startswith("sleep:"):
                assert events[position + 1].startswith("request:")

    async def test_run_waits_its_delay_before_a_later_smelt_lookup(
        self,
        world: GitWorld,
        runs: _Runs,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A covering track on `OTHER_REFERENCE` causes a second SMELT
        lookup after `src.suse.de` requests; the run's delay precedes it."""
        tracks = await _covered_pair(world, fake)
        events: list[str] = []
        fake.events = events
        sleeps = record_sleeps(monkeypatch, events)

        run = await _run(runs, delay=0.5)

        assert _outcome(run) == ("success", 2, 0, 2, 0)
        _assert_waits_before_the_later_lookup(events, 0.5)
        requests = [e for e in events if e.startswith("request:")]
        assert sleeps == [0.5] * (len(requests) - 1)
        for track in tracks:
            assert await track_state(world, track) == FIXED

    async def test_reconciliation_waits_its_delay_before_a_later_smelt_lookup(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tracks = await _covered_pair(world, fake)
        events: list[str] = []
        fake.events = events
        sleeps = record_sleeps(monkeypatch, events)

        await reconcile(fake, tracks, request_delay=0.25)

        _assert_waits_before_the_later_lookup(events, 0.25)
        requests = [e for e in events if e.startswith("request:")]
        assert sleeps == [0.25] * (len(requests) - 1)

    async def test_catch_up_waits_the_class_default_delay(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        first = await seed.track(ticket, package_name="fictional-a")
        second = await seed.track(ticket, package_name="fictional-b")
        await seed.commit()
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        events: list[str] = []
        fake.events = events
        sleeps = record_sleeps(monkeypatch, events)
        monkeypatch.setattr(DetectGitTrackReleases, "default_request_delay", 0.25)

        await DetectGitTrackReleases().catch_up(
            str(ticket.id), await world.open_session()
        )

        requests = [e for e in events if e.startswith("request:")]
        assert sleeps == [0.25] * (len(requests) - 1)
        assert await track_state(world, second) == FIXED

    async def test_execute_outside_a_run_uses_the_class_delay(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        sleeps = record_sleeps(monkeypatch, [])
        monkeypatch.setattr(DetectGitTrackReleases, "default_request_delay", 0.75)

        await DetectGitTrackReleases().execute(await world.open_session())

        assert sleeps
        assert set(sleeps) == {0.75}
        assert await track_state(world, second) == FIXED

    async def test_zero_delay_reconciliation_never_waits(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _fixed(fake, track)
        sleeps = record_sleeps(monkeypatch, [])

        await reconcile(fake, [track])

        assert sleeps == []


# ---------------------------------------------------------------------------
# catch_up() (Triggers; Per-Ticket Catch-Up)
# ---------------------------------------------------------------------------


class TestCatchUp:
    @pytest.mark.parametrize(
        "case", ["missing", "inactive", "cveless", "settled", "ibs_only"]
    )
    async def test_silent_return_without_request_client_or_token_check(
        self,
        world: GitWorld,
        fake: FakeGit,
        clients: _Clients,
        monkeypatch: pytest.MonkeyPatch,
        case: str,
    ) -> None:
        _unconfigure(monkeypatch)
        seed = GitSeed(world.session, world)
        ticket_id = uuid.uuid4()
        if case != "missing":
            status = (
                TicketStatus.RESOLVED if case == "inactive" else TicketStatus.ANALYSIS
            )
            ticket = await seed.ticket(status, with_cve=case != "cveless")
            ticket_id = ticket.id
            kwargs: dict[str, Any] = {}
            if case == "settled":
                kwargs = {
                    "status": PackageStatus.FIXED,
                    "delivery_status": DeliveryStatus.RELEASED,
                }
            if case == "ibs_only":
                kwargs = {"workflow": WorkflowType.IBS}
            await seed.track(ticket, **kwargs)
        await seed.commit()
        session = await world.open_session()

        with capture_logs() as logs:
            await DetectGitTrackReleases().catch_up(str(ticket_id), session)

        assert logs == []
        assert fake.requests == []
        assert clients.created == []
        assert not session.in_transaction()

    async def test_token_guard_applies_after_a_track_is_found(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        _unconfigure(monkeypatch)

        with pytest.raises(FetcherError) as raised:
            await DetectGitTrackReleases().catch_up(
                str(track.ticket_id), await world.open_session()
            )

        assert str(raised.value) == TOKEN_NOT_CONFIGURED
        assert fake.requests == []

    async def test_only_the_tickets_tracks_are_reconciled_without_metrics(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        mine, other = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, mine)
        spies = {}
        for helper in (
            "record_succeeded",
            "record_failed",
            "record_created",
            "record_updated",
        ):
            spies[helper] = Mock()
            monkeypatch.setattr(BaseFetcher, helper, spies[helper])
        session = await world.open_session()

        with capture_logs() as logs:
            await DetectGitTrackReleases().catch_up(str(mine.ticket_id), session)

        assert await track_state(world, mine) == FIXED
        assert await track_state(world, other) == UNCHANGED
        assert not any(other.package_name in url for url in fake.urls)
        for spy in spies.values():
            spy.assert_not_called()
        assert logged(logs, "git_track_release_run_completed") == [
            run_completed(1, updated=1, ticket_id=mine.ticket_id)
        ]
        assert not session.in_transaction()
        assert not session.new
        assert not session.dirty

    async def test_partial_failure_returns_normally(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        fixed = await seed.track(ticket, package_name="fictional-a")
        broken = await seed.track(ticket, package_name="fictional-b")
        await seed.commit()
        _fixed(fake, fixed)
        _broken(fake, broken)

        with capture_logs() as logs:
            await DetectGitTrackReleases().catch_up(
                str(ticket.id), await world.open_session()
            )

        assert await track_state(world, fixed) == FIXED
        assert logged(logs, TRACK_FAILED) == [track_failed(broken, "http_status", 500)]

    async def test_all_failed_raises_the_sanitized_error(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        for name in ("fictional-a", "fictional-b"):
            await seed.track(ticket, package_name=name)
        await seed.commit()
        fake.add(smelt(REFERENCE), http_status(502))

        with pytest.raises(FetcherError) as raised:
            await DetectGitTrackReleases().catch_up(
                str(ticket.id), await world.open_session()
            )

        assert str(raised.value) == "All 2 Git track release checks failed"
        assert raised.value.__cause__ is None

    async def test_unauthorized_after_a_committed_track_fails_the_rest(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        tracks = [
            await seed.track(ticket, package_name=name)
            for name in ("fictional-a", "fictional-b", "fictional-c")
        ]
        await seed.commit()
        first, second, third = tracks
        _fixed(fake, first)
        _broken(fake, second, 401)

        with capture_logs() as logs:
            await DetectGitTrackReleases().catch_up(
                str(ticket.id), await world.open_session()
            )

        assert await track_state(world, first) == FIXED
        assert logged(logs, TRACK_FAILED) == [
            track_failed(second, "unauthorized"),
            track_failed(third, "unauthorized"),
        ]
        assert not any(third.package_name in url for url in fake.urls)

    @pytest.mark.parametrize("where", ["selection", "snapshot"])
    async def test_failed_selection_raises_the_enumeration_error(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        where: str,
    ) -> None:
        (track,) = await _tracks(world, "fictional-a")
        error = OperationalError("SELECT", None, Exception("fictional"))

        async def failing(*_: Any, **__: Any) -> Any:
            raise error

        if where == "selection":
            monkeypatch.setattr(detector, "select_git_track_ids", failing)
        else:
            monkeypatch.setattr(git_track_release, "load_git_track_snapshots", failing)

        with pytest.raises(FetcherError) as raised:
            await DetectGitTrackReleases().catch_up(
                str(track.ticket_id), await world.open_session()
            )

        assert str(raised.value) == ENUMERATION_FAILED
        assert fake.requests == []

    async def test_unauthorized_for_every_track_raises_the_all_failed_error(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        for name in ("fictional-a", "fictional-b"):
            await seed.track(ticket, package_name=name)
        await seed.commit()
        fake.lookup(REFERENCE)
        fake.add(branch_url(CODESTREAM_REPO, "slfo-1.2"), http_status(401))

        with pytest.raises(FetcherError) as raised:
            await DetectGitTrackReleases().catch_up(
                str(ticket.id), await world.open_session()
            )

        assert str(raised.value) == "All 2 Git track release checks failed"
        assert TEST_TOKEN not in str(raised.value)
        assert len(fake.requests) == 2
