"""Tests for the outcomes, transactions, failures, and logs of the Git track
release reconciliation
(backend/app/services/packages/git_track_release.py,
`reconcile_git_track_releases()`, `_Run`, and `_apply_locally()`).

Owning specifications:

- docs/features/packages/git-track-release-detection.md (Source Results;
  Shared Reconciliation: Algorithm, Local Outcome; Fetcher: Error Handling,
  Structured Logs; Audit; Testing Requirements 10, 11, and 13).
- docs/features/platform/testing-strategy.md (Concurrency Testing and
  Lock-Wait Observation; Audit Trail Testing: atomicity).

Every test commits through its own sessions (a `GitWorld`, deleted at
teardown) and is served by `FakeGit`; the reconciliation's
`async_session_factory` is `UnitSessions` over `real_session_factory`, so
the snapshot session is unit 0 and each track's local unit follows. A
concurrent change is committed through an independent session before a
track's local unit takes the Ticket lock (`_before_unit()`). The package
service's evaluation date is pinned to `EVAL`. All data is fictional.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import replace
from typing import Any

import httpx
import pytest
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from app.core.enums import (
    DeliveryStatus,
    PackageStatus,
    TicketStatus,
)
from app.core.exceptions import TicketNotMutableError
from app.database import register_post_commit_callback
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service, task_publication
from app.services.packages import git_track_release
from app.services.packages.git_track_release import (
    GitTrackReleaseOutcome,
    GitTrackSelectionError,
    GitTrackSnapshot,
)
from app.services.packages.suse_git_client import SuseGitUnauthorizedError
from tests.support.database import assert_lock_wait
from tests.support.git_track_release import (
    CODESTREAM_REPO,
    OTHER_REFERENCE,
    PACKAGE,
    POOL,
    REFERENCE,
    SIBLING_PACKAGE,
    TRACK_FAILED,
    TRACK_STALE,
    FakeGit,
    GitSeed,
    GitTrack,
    GitWorld,
    TrackState,
    branch_url,
    commit,
    commit_error,
    entry,
    entry_url,
    events_of,
    fixes,
    http_status,
    install_settings,
    install_units,
    kinds,
    listing_url,
    logged,
    own,
    pulls_url,
    raising,
    reconcile,
    record_sleeps,
    row,
    rows_of,
    run_completed,
    source_unobservable,
    ticket_locked,
    track_failed,
    track_stale,
    track_state,
)
from tests.support.ibs_product_release import Publish, UnitSessions
from tests.support.ibs_track_release import TrackUnitSessions, register_after_fixed
from tests.support.suse_git import json_response, raw_response, smelt
from tests.support.ticket_mutations import EVAL, ignore_reason_for

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

PACKAGE_REPO = f"{POOL}/{PACKAGE}"
WAIT = 5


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


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[GitWorld]:
    created = GitWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


async def _tracks(world: GitWorld, *packages: str, **kwargs: Any) -> list[GitTrack]:
    """One committed track per package name, each below its own Ticket, in
    processing order (package names ascending)."""
    seed = GitSeed(world.session, world)
    created = [
        await seed.track(await seed.ticket(), package_name=name, **kwargs)
        for name in packages
    ]
    await seed.commit()
    return sorted(created, key=lambda track: track.package_name)


def _fixed(fake: FakeGit, track: GitTrack, *, lookup: bool = True) -> None:
    """The track's package names its CVE once in the codestream."""
    fake.observed(*fixes(track.cve, 1), package=track.package_name, lookup=lookup)


async def _commit(world: GitWorld, *statements: Any) -> None:
    session = await world.open_session()
    for statement in statements:
        await session.execute(statement)
    await session.commit()


def _before_unit(
    monkeypatch: pytest.MonkeyPatch,
    action: Callable[[GitTrackSnapshot], Awaitable[None]],
    *,
    once: bool = True,
) -> None:
    """Await `action(snapshot)` in a track's local unit before its first
    statement (before the Ticket lock); only for the first unit when
    `once`."""
    original = git_track_release._apply_locally
    done: list[bool] = []

    async def wrapped(
        db: AsyncSession, snapshot: GitTrackSnapshot, observation: Any
    ) -> Any:
        if not (once and done):
            done.append(True)
            await action(snapshot)
        return await original(db, snapshot, observation)

    monkeypatch.setattr(git_track_release, "_apply_locally", wrapped)


def _failing_after(
    monkeypatch: pytest.MonkeyPatch, name: str, error: BaseException
) -> None:
    """Make `package_service.<name>()` raise `error` after the real call."""
    original = getattr(package_service, name)

    async def failing(db: AsyncSession, **kwargs: Any) -> Any:
        await original(db, **kwargs)
        raise error

    monkeypatch.setattr(package_service, name, failing)


UNCHANGED = TrackState(PackageStatus.ANALYSIS.value, DeliveryStatus.PENDING.value, None)
FIXED = TrackState(PackageStatus.FIXED.value, DeliveryStatus.RELEASED.value, 1)


# ---------------------------------------------------------------------------
# Source results
# ---------------------------------------------------------------------------


def _unknown(fake: FakeGit) -> None:
    fake.unknown(REFERENCE)


def _missing_location(fake: FakeGit) -> None:
    fake.lookup(REFERENCE, url=None)


def _other_entry_type(fake: FakeGit) -> None:
    fake.lookup(REFERENCE)
    fake.branch(CODESTREAM_REPO, "slfo-1.2", commit("cs"))
    fake.other_entry(CODESTREAM_REPO, PACKAGE, commit("cs"))


def _package_absent(fake: FakeGit) -> None:
    fake.lookup(REFERENCE)
    fake.branch(CODESTREAM_REPO, "slfo-1.2", commit("cs"))
    fake.absent_entry(CODESTREAM_REPO, PACKAGE, commit("cs"))


def _changelog_absent(fake: FakeGit) -> None:
    fake.lookup(REFERENCE)
    fake.branch(CODESTREAM_REPO, "slfo-1.2", commit("cs"))
    fake.submodule_entry(
        CODESTREAM_REPO,
        PACKAGE,
        commit("cs"),
        target=commit("pkg"),
        url=f"../../{PACKAGE_REPO}",
    )
    fake.state(PACKAGE_REPO, commit("pkg"), files={"fictional-package.spec": b"x"})


class TestSourceResults:
    @pytest.mark.parametrize(
        ("serve", "reason"),
        [
            pytest.param(_unknown, "codestream_unknown", id="unknown"),
            pytest.param(_missing_location, "unsupported_repository", id="location"),
            pytest.param(_other_entry_type, "unsupported_repository", id="entry-type"),
            pytest.param(_package_absent, "package_absent", id="absent"),
            pytest.param(_changelog_absent, "changelog_absent", id="changelog"),
        ],
    )
    async def test_each_unobservable_reason_is_a_logged_no_op(
        self,
        world: GitWorld,
        fake: FakeGit,
        serve: Callable[[FakeGit], None],
        reason: str,
    ) -> None:
        seed = GitSeed(world.session, world)
        first = await seed.track(await seed.ticket())
        second = await seed.track(await seed.ticket())
        await seed.row(second, 5)
        await seed.commit()
        serve(fake)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [first, second])

        assert kinds(outcomes) == {first.id: "no_op", second.id: "no_op"}
        assert own(logs) == [
            source_unobservable(REFERENCE, PACKAGE, 2, reason),
            run_completed(2, no_op=2),
        ]
        assert await track_state(world, first) == UNCHANGED
        assert await rows_of(world, second) == [row(5)]

    @pytest.mark.parametrize(
        ("responder", "category", "code"),
        [
            pytest.param(
                raising(httpx.ConnectError("fictional refused")),
                "transport",
                None,
                id="transport",
            ),
            pytest.param(http_status(503), "http_status", 503, id="status"),
            pytest.param(http_status(404), "http_status", 404, id="not-found"),
            pytest.param(
                raw_response(
                    b"{not json", headers={"content-type": "application/json"}
                ),
                "invalid_response",
                None,
                id="invalid",
            ),
            pytest.param(
                raising(ValueError("fictional")), "unexpected", None, id="unexpected"
            ),
        ],
    )
    async def test_one_failed_and_one_successful_source_fails_the_track(
        self,
        world: GitWorld,
        fake: FakeGit,
        responder: Any,
        category: str,
        code: int | None,
    ) -> None:
        """The own codestream is observed with a fix; the branch of the
        covering codestream fails. Nothing changes."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        fake.observed(*fixes(track.cve, 1))
        fake.lookup(OTHER_REFERENCE, repository="fictional-products/Broken")
        fake.add(branch_url("fictional-products/Broken", "slfo-1.2"), responder)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, category, code)]
        assert await track_state(world, track) == UNCHANGED
        assert await events_of(world, track.ticket_id) == []

    async def test_smelt_lookup_failure_is_an_http_status_failure(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        fake.add(smelt(REFERENCE), http_status(500))

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "http_status", 500)]

    async def test_smelt_result_of_another_type_is_an_invalid_response(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        fake.lookup(REFERENCE, codestream_type="IBS")

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "invalid_response")]

    async def test_unobservable_source_is_logged_once_per_codestream_and_package(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        tracks = [await seed.track(await seed.ticket()) for _ in range(3)]
        sibling = await seed.track(await seed.ticket(), package_name=SIBLING_PACKAGE)
        await seed.commit()
        fake.unknown(REFERENCE)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [*tracks, sibling])

        assert set(kinds(outcomes).values()) == {"no_op"}
        assert logged(logs, "git_track_release_source_unobservable") == [
            source_unobservable(REFERENCE, PACKAGE, 3, "codestream_unknown"),
            source_unobservable(REFERENCE, SIBLING_PACKAGE, 1, "codestream_unknown"),
        ]
        assert fake.count(smelt(REFERENCE)) == 1


# ---------------------------------------------------------------------------
# Stale and changed scope (Local Outcome step 2)
# ---------------------------------------------------------------------------


class TestStale:
    @pytest.mark.parametrize(
        "status",
        [TicketStatus.RESOLVED, TicketStatus.IGNORED, TicketStatus.DUPLICATED],
    )
    async def test_ticket_leaving_the_active_states_is_a_stale_no_op(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        status: TicketStatus,
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        values: dict[str, Any] = {
            "status": status.value,
            "ignore_reason": ignore_reason_for(status),
        }
        if status is TicketStatus.DUPLICATED:
            seed = GitSeed(world.session, world)
            values["duplicate_of_id"] = (await seed.ticket(with_cve=False)).id
            await seed.commit()

        async def leave(_: GitTrackSnapshot) -> None:
            await _commit(
                world,
                update(Ticket).where(Ticket.id == track.ticket_id).values(**values),
            )

        _before_unit(monkeypatch, leave)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert logged(logs, TRACK_STALE) == [track_stale(track)]
        assert await track_state(world, track) == UNCHANGED
        assert await events_of(world, track.ticket_id) == []

    @pytest.mark.parametrize("change", ["reference", "workflow", "cve", "package"])
    async def test_changed_scope_is_a_stale_no_op(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        change: str,
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        seed = GitSeed(world.session, world)
        other_cve = await seed.cve()
        other_package = TicketPackage(ticket_id=track.ticket_id, package_name="moved")
        world.session.add(other_package)
        await seed.commit()
        statement: Any = {
            "reference": update(TicketPackageTrack)
            .where(TicketPackageTrack.id == track.id)
            .values(reference="EXAMPLE:SLFO:9.9"),
            "workflow": update(TicketPackageTrack)
            .where(TicketPackageTrack.id == track.id)
            .values(workflow_type="ibs"),
            "cve": update(Ticket)
            .where(Ticket.id == track.ticket_id)
            .values(cve_id=other_cve.id),
            "package": update(TicketPackageTrack)
            .where(TicketPackageTrack.id == track.id)
            .values(ticket_package_id=other_package.id),
        }[change]

        async def changed(_: GitTrackSnapshot) -> None:
            await _commit(world, statement)

        _before_unit(monkeypatch, changed)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert logged(logs, TRACK_STALE) == [track_stale(track)]
        assert (await track_state(world, track)).status == PackageStatus.ANALYSIS.value
        assert await events_of(world, track.ticket_id) == []
        assert await rows_of(world, track) == []


# ---------------------------------------------------------------------------
# Concurrent invocations (Local Outcome step 3), independent sessions
# ---------------------------------------------------------------------------


class TestConcurrentInvocation:
    @pytest.mark.parametrize("evidence", ["pull_request", "fix"])
    async def test_concurrent_invocation_with_the_same_result_is_a_no_op(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        evidence: str,
    ) -> None:
        """The second invocation commits the same observation before the
        first one's local unit."""
        (track,) = await _tracks(world, PACKAGE)
        if evidence == "fix":
            _fixed(fake, track)
        else:
            source = fake.observed(entry("unrelated"))
            fake.open_pulls(
                source, fake.pr(source, 7, head=fixes(track.cve, 1), base=())
            )
        inner: list[GitTrackReleaseOutcome] = []

        async def concurrent(_: GitTrackSnapshot) -> None:
            inner.extend(await reconcile(fake, [track]))

        _before_unit(monkeypatch, concurrent)

        outcomes = await reconcile(fake, [track])

        expected = "created" if evidence == "pull_request" else "updated"
        assert kinds(inner) == {track.id: expected}
        assert kinds(outcomes) == {track.id: "no_op"}
        if evidence == "fix":
            assert await track_state(world, track) == FIXED
            assert await events_of(world, track.ticket_id) == [track.fixed_event()]
        else:
            assert await rows_of(world, track) == [row(7)]

    async def test_concurrent_invocation_with_another_result_fails(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The second invocation sees one more open pull request and
        commits it; the first one's older observation is rejected."""
        (track,) = await _tracks(world, PACKAGE)
        source = fake.observed(entry("unrelated"))
        first = fake.pr(source, 7, head=fixes(track.cve, 1), base=())
        fake.open_pulls(source, first)
        inner: list[GitTrackReleaseOutcome] = []

        async def concurrent(_: GitTrackSnapshot) -> None:
            fake.open_pulls(
                source, first, fake.pr(source, 8, head=fixes(track.cve, 1), base=())
            )
            inner.extend(await reconcile(fake, [track]))

        _before_unit(monkeypatch, concurrent)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(inner) == {track.id: "created"}
        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "concurrent_update")]
        assert await rows_of(world, track) == [row(7), row(8)]

    async def test_concurrent_fix_evidence_count_change_fails_an_older_fixed(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Another invocation stored a higher fix count meanwhile: this
        observation would still request `FIXED` and write its own count."""
        (track,) = await _tracks(world, PACKAGE, status=PackageStatus.AFFECTED)
        fake.observed(*fixes(track.cve, 2))

        async def concurrent(_: GitTrackSnapshot) -> None:
            await _commit(
                world,
                update(TicketPackageTrack)
                .where(TicketPackageTrack.id == track.id)
                .values(fix_evidence_count=1),
            )

        _before_unit(monkeypatch, concurrent)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "concurrent_update")]
        assert await track_state(world, track) == TrackState(
            PackageStatus.AFFECTED.value, DeliveryStatus.PENDING.value, 1
        )

    async def test_ticket_lock_serializes_two_invocations(
        self,
        world: GitWorld,
        fake: FakeGit,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
        db_session_factory: Factory,
    ) -> None:
        """Invocation A holds the Ticket lock inside its unit; invocation
        B's unit waits for it (observed in PostgreSQL's lock manager). When
        A is cancelled and rolled back, B applies the observation."""
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        original = package_service.set_track_delivery_status
        holding = asyncio.Event()
        held: list[bool] = []

        async def hold_once(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if not held:
                held.append(True)
                await db.flush()
                holding.set()
                await asyncio.Event().wait()
            return result

        monkeypatch.setattr(package_service, "set_track_delivery_status", hold_once)
        holder = await db_session_factory()
        waiter = await db_session_factory()
        units.queued = [await db_session_factory(), holder]
        first = world.start(holder, reconcile(fake, [track]))
        await asyncio.wait_for(holding.wait(), timeout=WAIT)
        units.queued = [await db_session_factory(), waiter]
        second = world.start(waiter, reconcile(fake, [track]))

        await assert_lock_wait(second, waiter=waiter, blocked_by=holder)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first

        outcomes = await asyncio.wait_for(second, timeout=WAIT)
        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == FIXED


# ---------------------------------------------------------------------------
# Transactions (Local Outcome; Testing Requirement 11)
# ---------------------------------------------------------------------------


class TestTransactions:
    @pytest.mark.parametrize(
        ("error", "category"),
        [
            pytest.param(RuntimeError("fictional"), "unexpected", id="unexpected"),
            pytest.param(
                IntegrityError("INSERT", None, Exception("fictional")),
                "database",
                id="database",
            ),
            pytest.param(
                package_service.TrackNotFoundError(), "unexpected", id="service"
            ),
        ],
    )
    async def test_every_write_rolls_back_together(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        error: Exception,
        category: str,
    ) -> None:
        """The failure is raised after rows, delivery, status, and the
        `track_status_changed` event were written and flushed."""
        (track,) = await _tracks(world, PACKAGE)
        source = fake.observed(*fixes(track.cve, 1))
        fake.open_pulls(source, fake.pr(source, 7, head=fixes(track.cve, 1), base=()))
        _failing_after(monkeypatch, "set_track_status", error)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, category)]
        assert await track_state(world, track) == UNCHANGED
        assert await rows_of(world, track) == []
        assert await events_of(world, track.ticket_id) == []

    async def test_rows_delivery_status_audit_and_count_commit_together(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        source = fake.observed(*fixes(track.cve, 1))
        fake.open_pulls(source, fake.pr(source, 7, head=fixes(track.cve, 1), base=()))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "created"}
        assert await track_state(world, track) == FIXED
        assert await rows_of(world, track) == [row(7)]
        assert await events_of(world, track.ticket_id) == [track.fixed_event()]

    async def test_invalid_delivery_transition_fails_and_rolls_back(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)

        async def rejecting(db: AsyncSession, **kwargs: Any) -> Any:
            raise package_service.InvalidDeliveryStatusTransition(
                DeliveryStatus.PENDING, kwargs["delivery_status"]
            )

        monkeypatch.setattr(package_service, "set_track_delivery_status", rejecting)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [
            track_failed(track, "invalid_delivery_transition")
        ]
        assert await track_state(world, track) == UNCHANGED

    async def test_ticket_not_mutable_inside_the_unit_is_a_stale_no_op(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        source = fake.observed(*fixes(track.cve, 1))
        fake.open_pulls(source, fake.pr(source, 7, head=fixes(track.cve, 1), base=()))

        async def not_mutable(db: AsyncSession, **kwargs: Any) -> Any:
            raise TicketNotMutableError()

        monkeypatch.setattr(package_service, "set_track_delivery_status", not_mutable)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert logged(logs, TRACK_STALE) == [track_stale(track)]
        assert await rows_of(world, track) == []

    async def test_rejected_system_fixed_fails_and_rolls_back(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An invariant violation of `set_track_status()` (a system `FIXED`
        is never rejected) fails the track without a write."""
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        original = package_service.set_track_status

        async def rejecting(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            return replace(result, outcome=package_service.MutationOutcome.REJECTED)

        monkeypatch.setattr(package_service, "set_track_status", rejecting)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "unexpected")]
        assert await track_state(world, track) == UNCHANGED
        assert await events_of(world, track.ticket_id) == []

    async def test_failed_sibling_does_not_affect_a_committed_track(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        for index, track in enumerate((first, second, third)):
            _fixed(fake, track, lookup=index == 0)
        original = package_service.set_track_status

        async def failing_second(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if kwargs["track_id"] == second.id:
                raise RuntimeError("fictional")
            return result

        monkeypatch.setattr(package_service, "set_track_status", failing_second)

        outcomes = await reconcile(fake, [first, second, third])

        assert [(o.track_id, o.kind) for o in outcomes] == [
            (first.id, "updated"),
            (second.id, "failed"),
            (third.id, "updated"),
        ]
        assert await track_state(world, first) == FIXED
        assert await track_state(world, second) == UNCHANGED
        assert await track_state(world, third) == FIXED

    async def test_no_request_or_wait_while_a_ticket_lock_is_held(
        self,
        world: GitWorld,
        fake: FakeGit,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Three packages (one with an open pull request, one failing), a
        request delay: every request and wait happens outside every
        session, and no Ticket row is locked when a request is sent."""
        tracks = await _tracks(world, "fictional-a", "fictional-b", "fictional-c")
        first, second, third = tracks
        _fixed(fake, first)
        source = fake.observed(
            entry("unrelated"), package=second.package_name, lookup=False
        )
        fake.open_pulls(source, fake.pr(source, 4, head=fixes(second.cve, 1), base=()))
        broken = fake.observed(
            entry("unrelated"), package=third.package_name, lookup=False
        )
        fake.add(pulls_url(broken.repository, broken.branch, "open"), http_status(500))
        events: list[str] = []
        units.events = events
        fake.events = events
        sleeps = record_sleeps(monkeypatch, events)
        locked: list[bool] = []

        async def probe(_: httpx.Request) -> None:
            for track in tracks:
                locked.append(await ticket_locked(world, track.ticket_id))

        fake.on_request = probe

        outcomes = await reconcile(fake, tracks, request_delay=0.5)

        assert kinds(outcomes) == {
            first.id: "updated",
            second.id: "created",
            third.id: "failed",
        }
        assert locked
        assert not any(locked)
        inside = False
        for position, event in enumerate(events):
            if event == "unit":
                assert not inside
                inside = True
            elif event == "close":
                inside = False
            elif event.startswith(("request:", "sleep:")):
                assert not inside, events
            if event.startswith("sleep:"):
                assert events[position + 1].startswith("request:"), events
        requests = [event for event in events if event.startswith("request:")]
        assert events[0] == "unit"
        assert events[2] == requests[0]
        assert sleeps == [0.5] * (len(requests) - 1)

    async def test_registered_convergence_effect_rolls_back_the_unit(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        register_after_fixed(monkeypatch)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert logged(logs, TRACK_FAILED) == [track_failed(track, "unexpected")]
        assert await track_state(world, track) == UNCHANGED
        assert await events_of(world, track.ticket_id) == []

    async def test_registered_post_commit_callback_rolls_back_the_unit(
        self,
        world: GitWorld,
        fake: FakeGit,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        original = package_service.set_track_status
        ran: list[bool] = []

        async def callback() -> None:
            ran.append(True)

        async def registering(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            register_post_commit_callback(db, callback)
            return result

        monkeypatch.setattr(package_service, "set_track_status", registering)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert await track_state(world, track) == UNCHANGED
        assert ran == []
        assert publication.calls == []

    async def test_definitely_failed_commit_fails_the_track_only(
        self, world: GitWorld, fake: FakeGit, units: UnitSessions
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        units.failing_commit = (1, commit_error("40001"))

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [first, second])

        assert kinds(outcomes) == {first.id: "failed", second.id: "updated"}
        assert logged(logs, TRACK_FAILED) == [track_failed(first, "database")]
        assert await track_state(world, first) == UNCHANGED
        assert await events_of(world, first.ticket_id) == []
        assert await track_state(world, second) == FIXED

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(commit_error(None), id="no-sqlstate"),
            pytest.param(commit_error("08006"), id="connection-class"),
            pytest.param(
                commit_error("40001", connection_invalidated=True), id="invalid"
            ),
        ],
    )
    async def test_ambiguous_commit_ends_the_invocation(
        self, world: GitWorld, fake: FakeGit, units: UnitSessions, error: Exception
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        for index, track in enumerate((first, second, third)):
            _fixed(fake, track, lookup=index == 0)
        units.failing_commit = (2, error)
        received: list[GitTrackReleaseOutcome] = []

        with capture_logs() as logs, pytest.raises(OperationalError) as raised:
            await reconcile(fake, [first, second, third], hook=received.append)

        assert raised.value is error
        assert kinds(received) == {first.id: "updated"}
        assert logged(logs, TRACK_FAILED) == []
        assert logged(logs, "git_track_release_run_completed") == []
        assert await track_state(world, first) == FIXED
        assert await track_state(world, second) == UNCHANGED
        assert await track_state(world, third) == UNCHANGED

    async def test_ambiguous_commit_after_the_database_committed_propagates(
        self,
        world: GitWorld,
        fake: FakeGit,
        real_session_factory: async_sessionmaker[AsyncSession],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        sessions = TrackUnitSessions(real_session_factory)
        monkeypatch.setattr(git_track_release, "async_session_factory", sessions)
        (track,) = await _tracks(world, PACKAGE)
        _fixed(fake, track)
        error = commit_error(None)
        sessions.after_commit_error = (1, error)
        received: list[GitTrackReleaseOutcome] = []

        with pytest.raises(OperationalError):
            await reconcile(fake, [track], hook=received.append)

        assert received == []
        assert await track_state(world, track) == FIXED


# ---------------------------------------------------------------------------
# HTTP 401 (Error Handling)
# ---------------------------------------------------------------------------


class TestUnauthorized:
    async def test_run_policy_raises_after_a_committed_track(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        _fixed(fake, first)
        cs = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
        fake.add(entry_url(CODESTREAM_REPO, second.package_name, cs), http_status(401))
        received: list[GitTrackReleaseOutcome] = []

        with capture_logs() as logs, pytest.raises(SuseGitUnauthorizedError):
            await reconcile(fake, [first, second, third], hook=received.append)

        assert kinds(received) == {first.id: "updated"}
        assert fake.urls[-1] == entry_url(CODESTREAM_REPO, second.package_name, cs)
        assert logged(logs, TRACK_FAILED) == []
        assert await track_state(world, first) == FIXED
        assert await track_state(world, second) == UNCHANGED

    async def test_catch_up_policy_fails_the_current_and_remaining_tracks(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        source = fake.observed(*fixes(first.cve, 1), package=first.package_name)
        fake.open_pulls(source, fake.pr(source, 3, head=None))
        fake.add(
            listing_url(source.repository, commit(f"{source.repository}!3:head")),
            http_status(401),
        )

        with capture_logs() as logs:
            outcomes = await reconcile(
                fake, [first, second, third], unauthorized="fail_remaining"
            )

        assert [(o.track_id, o.kind) for o in outcomes] == [
            (first.id, "failed"),
            (second.id, "failed"),
            (third.id, "failed"),
        ]
        assert logged(logs, TRACK_FAILED) == [
            track_failed(track, "unauthorized") for track in (first, second, third)
        ]
        assert not any(second.package_name in url for url in fake.urls)
        for track in (first, second, third):
            assert await track_state(world, track) == UNCHANGED

    async def test_catch_up_policy_keeps_a_committed_track(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        cs = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
        fake.add(entry_url(CODESTREAM_REPO, second.package_name, cs), http_status(401))
        ticket_id = uuid.uuid4()

        with capture_logs() as logs:
            outcomes = await reconcile(
                fake,
                [first, second],
                unauthorized="fail_remaining",
                ticket_id=ticket_id,
            )

        assert kinds(outcomes) == {first.id: "updated", second.id: "failed"}
        assert logged(logs, "git_track_release_run_completed") == [
            run_completed(2, updated=1, failed=1, ticket_id=ticket_id)
        ]
        assert await track_state(world, first) == FIXED


# ---------------------------------------------------------------------------
# Signals and unexpected exceptions (Error Handling)
# ---------------------------------------------------------------------------


class TestSignals:
    @pytest.mark.parametrize(
        "signal",
        [asyncio.CancelledError, SoftTimeLimitExceeded, MemoryError],
        ids=["cancelled", "soft-limit", "memory"],
    )
    @pytest.mark.parametrize("where", ["read", "unit"])
    async def test_signal_during_a_track_propagates_without_a_result(
        self,
        world: GitWorld,
        fake: FakeGit,
        monkeypatch: pytest.MonkeyPatch,
        signal: type[BaseException],
        where: str,
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        if where == "read":
            cs = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
            fake.add(
                entry_url(CODESTREAM_REPO, second.package_name, cs), raising(signal())
            )
        else:
            _fixed(fake, second, lookup=False)
            original = package_service.set_track_status

            async def signalling(db: AsyncSession, **kwargs: Any) -> Any:
                result = await original(db, **kwargs)
                if kwargs["track_id"] == second.id:
                    raise signal()
                return result

            monkeypatch.setattr(package_service, "set_track_status", signalling)
        received: list[GitTrackReleaseOutcome] = []

        with capture_logs() as logs, pytest.raises(signal):
            await reconcile(fake, [first, second], hook=received.append)

        assert kinds(received) == {first.id: "updated"}
        assert logged(logs, TRACK_FAILED) == []
        assert await track_state(world, first) == FIXED
        assert await track_state(world, second) == UNCHANGED
        assert await events_of(world, second.ticket_id) == []

    async def test_unexpected_exception_while_observing_fails_only_that_track(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        _fixed(fake, first)
        _fixed(fake, second, lookup=False)
        original = git_track_release._observe

        async def failing(reads: Any, snapshot: GitTrackSnapshot, *args: Any) -> Any:
            if snapshot.track_id == first.id:
                raise RuntimeError("fictional")
            return await original(reads, snapshot, *args)

        monkeypatch.setattr(git_track_release, "_observe", failing)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [first, second])

        assert kinds(outcomes) == {first.id: "failed", second.id: "updated"}
        assert logged(logs, TRACK_FAILED) == [track_failed(first, "unexpected")]


# ---------------------------------------------------------------------------
# Selection failure, empty selection, hook, completion log
# ---------------------------------------------------------------------------


class TestInvocation:
    async def test_snapshot_failure_raises_a_selection_error_before_any_request(
        self, world: GitWorld, fake: FakeGit, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (track,) = await _tracks(world, PACKAGE)
        error = OperationalError("SELECT", None, Exception("fictional"))

        async def failing(*_: Any) -> Any:
            raise error

        monkeypatch.setattr(git_track_release, "load_git_track_snapshots", failing)

        with pytest.raises(GitTrackSelectionError) as raised:
            await reconcile(fake, [track])

        assert raised.value.__cause__ is error
        assert fake.requests == []

    async def test_empty_selection_sends_no_request_and_logs_completion(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        (settled,) = await _tracks(
            world,
            PACKAGE,
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [settled, uuid.uuid4()])

        assert outcomes == []
        assert fake.requests == []
        assert own(logs) == [run_completed(0)]

    async def test_hook_receives_each_result_once_after_its_commit(
        self, world: GitWorld, fake: FakeGit, units: UnitSessions
    ) -> None:
        first, second, third = await _tracks(
            world, "fictional-a", "fictional-b", "fictional-c"
        )
        _fixed(fake, first)
        fake.observed(entry("unrelated"), package=second.package_name, lookup=False)
        cs = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
        fake.add(entry_url(CODESTREAM_REPO, third.package_name, cs), http_status(500))
        events: list[str] = []
        units.events = events

        def hook(outcome: GitTrackReleaseOutcome) -> None:
            events.append(f"hook:{outcome.kind}")

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [first, second, third], hook=hook)

        assert [o.kind for o in outcomes] == ["updated", "no_op", "failed"]
        hooks = [e for e in events if e.startswith(("hook:", "commit"))]
        assert hooks == ["commit", "hook:updated", "hook:no_op", "hook:failed"]
        assert logged(logs, "git_track_release_run_completed") == [
            run_completed(3, updated=1, no_op=1, failed=1)
        ]

    async def test_failure_log_carries_http_status_only_for_that_reason(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        first, second = await _tracks(world, "fictional-a", "fictional-b")
        cs = commit(f"{REFERENCE}:{CODESTREAM_REPO}")
        fake.lookup(REFERENCE)
        fake.branch(CODESTREAM_REPO, "slfo-1.2", cs)
        fake.add(entry_url(CODESTREAM_REPO, first.package_name, cs), http_status(429))
        fake.add(
            entry_url(CODESTREAM_REPO, second.package_name, cs),
            json_response({"type": "submodule"}),
        )

        with capture_logs() as logs:
            await reconcile(fake, [first, second])

        assert logged(logs, TRACK_FAILED) == [
            track_failed(first, "http_status", 429),
            track_failed(second, "invalid_response"),
        ]
