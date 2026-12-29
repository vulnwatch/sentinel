"""Tests for the Git track release reconciliation
(backend/app/services/packages/git_track_release.py): selection, the
snapshot and coverage, codestream location outcomes, derivation, the
correction by an analyst, read reuse, audit, and privacy.

Owning specifications:

- docs/features/packages/git-track-release-detection.md (Scope; Sources of
  a Track: Codestream Location, Tracks That Serve the Same Products, Source
  Results; Evidence; Data Model: Fix Evidence Count; Derivation; Shared
  Reconciliation: Algorithm, Local Outcome; Audit; Security and Privacy;
  Testing Requirements 1, 2, 5, 8, 9, 13, and 17).
- docs/features/packages/package-model.md (Automatic Transitions).
- docs/features/platform/testing-strategy.md (Audit Trail Testing).

Pull requests (requirement 6) are covered by
`test_git_track_release_pull_requests.py`; outcomes, transactions,
failures, and logs (requirements 10 and 11) by
`test_git_track_release_outcomes.py`; the fetcher by
`test_detect_git_track_releases.py`.

Selection and snapshot tests run on the rolled back `db_session`. Every
reconciliation test commits through its own sessions, so it seeds a
`GitWorld` whose rows are deleted explicitly at teardown; the module-level
`async_session_factory` of the reconciliation is replaced by
`UnitSessions` over `real_session_factory`, and every request is served by
`FakeGit`. The package service's evaluation date is pinned to `EVAL`.
Unless a test states otherwise, a Ticket is an `Analysis` Ticket with its
own CVE, and a track is an `ANALYSIS`/`PENDING` Git track of `REFERENCE`
created at `TRACK_CREATED`. All data is fictional.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from app.core.enums import (
    DeliveryStatus,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
    Role,
    Scope,
    TicketStatus,
    WorkflowType,
)
from app.models.user import User
from app.services import package_service, task_publication
from app.services.packages.git_track_release import (
    GitTrackSnapshot,
    PullRequestRow,
    derive_delivery_status,
    load_git_track_snapshots,
    requests_fixed,
    select_git_track_ids,
)
from app.services.packages.suse_git_client import API_URL
from app.services.ticket_visibility import TicketCaller
from tests.support.git_track_release import (
    BRANCH,
    CHANGELOG_MARKER,
    CODESTREAM_REPO,
    GIT_HOST,
    MAINTAINER_EMAIL,
    OTHER_BRANCH,
    OTHER_CODESTREAM_REPO,
    OTHER_REFERENCE,
    PACKAGE,
    POOL,
    PR_BODY,
    PR_CREATED_UTC,
    PR_TITLE,
    REFERENCE,
    SIBLING_PACKAGE,
    SMELT_HOST,
    SOURCE_UNOBSERVABLE,
    THIRD_REFERENCE,
    TRACK_CREATED,
    TRACK_STATUS_CHANGED,
    FakeGit,
    GitSeed,
    GitTrack,
    GitWorld,
    TrackState,
    branch_url,
    commit,
    commit256,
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
    pull_url,
    pulls_url,
    reconcile,
    row,
    rows_of,
    run_completed,
    source_unobservable,
    ticket_status,
    track_state,
)
from tests.support.ibs_product_release import Publish, UnitSessions
from tests.support.suse_git import TEST_TOKEN, raw_response, smelt
from tests.support.ticket_mutations import BEFORE_EVAL, EVAL, RELEASED_AT, status_event

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

PACKAGE_REPO = f"{POOL}/{PACKAGE}"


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


async def _one(world: GitWorld, **kwargs: Any) -> GitTrack:
    """One committed track below its own Ticket."""
    seed = GitSeed(world.session, world)
    track = await seed.track(await seed.ticket(), **kwargs)
    await seed.commit()
    return track


async def _selected(db: AsyncSession, *tracks: GitTrack) -> list[uuid.UUID]:
    """The unrestricted selection limited to the given tracks."""
    ids = {track.id for track in tracks}
    return [track_id for track_id in await select_git_track_ids(db) if track_id in ids]


async def _snapshot(db: AsyncSession, track: GitTrack) -> GitTrackSnapshot:
    (snapshot,) = await load_git_track_snapshots(db, [track.id])
    return snapshot


def _state(
    status: PackageStatus,
    delivery: DeliveryStatus,
    evidence: int | None = None,
) -> TrackState:
    return TrackState(status.value, delivery.value, evidence)


# ---------------------------------------------------------------------------
# 1. Selection (Scope)
# ---------------------------------------------------------------------------


class TestSelection:
    async def test_only_active_tickets_with_cve_are_selected(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        by_status = {
            status: await seed.track(await seed.ticket(status))
            for status in TicketStatus
        }
        cveless = await seed.track(await seed.ticket(with_cve=False))

        selected = await _selected(db_session, cveless, *by_status.values())

        active = (TicketStatus.NEW, TicketStatus.ANALYSIS, TicketStatus.ANALYZED)
        assert selected == sorted(by_status[status].id for status in active)
        for status in (
            TicketStatus.RESOLVED,
            TicketStatus.IGNORED,
            TicketStatus.DUPLICATED,
        ):
            ticket_id = by_status[status].ticket_id
            assert await select_git_track_ids(db_session, ticket_id=ticket_id) == []
        assert await select_git_track_ids(db_session, ticket_id=cveless.ticket_id) == []

    async def test_ibs_track_is_not_selected(self, db_session: AsyncSession) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        git = await seed.track(ticket)
        ibs = await seed.track(
            ticket, "SUSE:SLE-15-SP6:Update", workflow=WorkflowType.IBS
        )

        assert await select_git_track_ids(db_session, ticket_id=ticket.id) == [git.id]
        assert await load_git_track_snapshots(db_session, [ibs.id]) == []

    @pytest.mark.parametrize(
        ("delivery", "status", "row_state", "selected"),
        [
            pytest.param(
                DeliveryStatus.RELEASED, PackageStatus.FIXED, None, False, id="settled"
            ),
            pytest.param(
                DeliveryStatus.RELEASED,
                PackageStatus.NOT_AFFECTED,
                GitPullRequestState.MERGED,
                False,
                id="settled-merged-row",
            ),
            pytest.param(
                DeliveryStatus.RELEASED,
                PackageStatus.WONT_FIX,
                GitPullRequestState.CLOSED,
                False,
                id="settled-closed-row",
            ),
            pytest.param(
                DeliveryStatus.IN_PROGRESS,
                PackageStatus.FIXED,
                None,
                True,
                id="not-released",
            ),
            pytest.param(
                DeliveryStatus.PENDING, PackageStatus.FIXED, None, True, id="pending"
            ),
            pytest.param(
                DeliveryStatus.RELEASED,
                PackageStatus.ANALYSIS,
                None,
                True,
                id="status-analysis",
            ),
            pytest.param(
                DeliveryStatus.RELEASED,
                PackageStatus.AFFECTED,
                None,
                True,
                id="status-affected",
            ),
            pytest.param(
                DeliveryStatus.RELEASED,
                PackageStatus.FIXED,
                GitPullRequestState.OPEN,
                True,
                id="open-pull-request",
            ),
        ],
    )
    async def test_settled_tracks_are_excluded_for_each_condition(
        self,
        db_session: AsyncSession,
        delivery: DeliveryStatus,
        status: PackageStatus,
        row_state: GitPullRequestState | None,
        selected: bool,
    ) -> None:
        """Settled: `RELEASED`, neither `ANALYSIS` nor `AFFECTED`, and no
        `open` pull request; failing any one condition selects the track."""
        seed = GitSeed(db_session)
        track = await seed.track(
            await seed.ticket(), status=status, delivery_status=delivery
        )
        if row_state is not None:
            await seed.row(track, 3, state=row_state)

        assert await _selected(db_session, track) == ([track.id] if selected else [])

    async def test_excluded_eol_and_ineligible_records_are_selected(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        eol = await seed.product(general_support_end_date=BEFORE_EVAL)
        tracks = [
            await seed.track(await seed.ticket(), excluded="track"),
            await seed.track(await seed.ticket(), excluded="package"),
            await seed.track(await seed.ticket(), products=[eol]),
            await seed.track(
                await seed.ticket(), products=[await seed.product()], eligible=False
            ),
        ]

        assert await _selected(db_session, *tracks) == sorted(t.id for t in tracks)

    async def test_snapshot_applies_scope_and_reads_every_field(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        track = await seed.track(
            await seed.ticket(),
            status=PackageStatus.AFFECTED,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            fix_evidence_count=2,
        )
        await seed.row(track, 9, state=GitPullRequestState.MERGED)
        await seed.row(track, 4)
        settled = await seed.track(
            await seed.ticket(),
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )

        snapshots = await load_git_track_snapshots(
            db_session, [settled.id, track.id, track.id, uuid.uuid4()]
        )

        assert len(snapshots) == 1
        snapshot = snapshots[0]
        assert snapshot.track_id == track.id
        assert snapshot.ticket_id == track.ticket_id
        assert snapshot.package_id == track.package_id
        assert snapshot.cve_id == track.cve
        assert snapshot.package_name == PACKAGE
        assert snapshot.reference == REFERENCE
        assert snapshot.created_at == TRACK_CREATED
        assert snapshot.status is PackageStatus.AFFECTED
        assert snapshot.delivery_status is DeliveryStatus.IN_PROGRESS
        assert snapshot.fix_evidence_count == 2
        assert [r.number for r in snapshot.rows] == [4, 9]
        assert snapshot.sources == (REFERENCE,)


# ---------------------------------------------------------------------------
# 5. Coverage of Products (Tracks That Serve the Same Products)
# ---------------------------------------------------------------------------


class TestCoverage:
    async def test_superset_covers_and_subset_does_not(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        first, second = await seed.product(), await seed.product()
        small = await seed.track(ticket, REFERENCE, products=[first])
        large = await seed.track(ticket, OTHER_REFERENCE, products=[first, second])

        assert (await _snapshot(db_session, small)).sources == (
            REFERENCE,
            OTHER_REFERENCE,
        )
        assert (await _snapshot(db_session, large)).sources == (OTHER_REFERENCE,)

    async def test_equal_sets_cover_each_other(self, db_session: AsyncSession) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        product = await seed.product()
        first = await seed.track(ticket, REFERENCE, products=[product])
        second = await seed.track(ticket, OTHER_REFERENCE, products=[product])

        assert (await _snapshot(db_session, first)).sources == (
            REFERENCE,
            OTHER_REFERENCE,
        )
        assert (await _snapshot(db_session, second)).sources == (
            OTHER_REFERENCE,
            REFERENCE,
        )

    async def test_overlap_without_containment_does_not_cover(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        a, b, c = await seed.product(), await seed.product(), await seed.product()
        first = await seed.track(ticket, REFERENCE, products=[a, b])
        await seed.track(ticket, OTHER_REFERENCE, products=[b, c])

        assert (await _snapshot(db_session, first)).sources == (REFERENCE,)

    async def test_other_package_ibs_and_other_ticket_never_cover(
        self, db_session: AsyncSession
    ) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        await seed.track(
            ticket, OTHER_REFERENCE, package_name=SIBLING_PACKAGE, products=[product]
        )
        await seed.track(
            ticket,
            "SUSE:SLE-15-SP6:Update",
            workflow=WorkflowType.IBS,
            products=[product],
        )
        await seed.track(await seed.ticket(), THIRD_REFERENCE, products=[product])

        assert (await _snapshot(db_session, track)).sources == (REFERENCE,)

    @pytest.mark.parametrize(
        "covering_kwargs",
        [
            pytest.param({"excluded": "track"}, id="excluded"),
            pytest.param(
                {
                    "status": PackageStatus.FIXED,
                    "delivery_status": DeliveryStatus.RELEASED,
                },
                id="settled",
            ),
            pytest.param({"eligible": False}, id="ineligible"),
        ],
    )
    async def test_excluded_settled_or_ineligible_track_covers(
        self, db_session: AsyncSession, covering_kwargs: dict[str, Any]
    ) -> None:
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        await seed.track(ticket, OTHER_REFERENCE, products=[product], **covering_kwargs)

        assert (await _snapshot(db_session, track)).sources == (
            REFERENCE,
            OTHER_REFERENCE,
        )

    async def test_excluded_occurrence_of_the_covering_track_still_covers(
        self, db_session: AsyncSession
    ) -> None:
        """The covering track's only occurrence of the shared Product is
        excluded (its own `deleted_at`): it still belongs to its set."""
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        covering = await seed.track(ticket, OTHER_REFERENCE)
        await seed.occurrence(covering, product, excluded=True)

        assert (await _snapshot(db_session, track)).sources == (
            REFERENCE,
            OTHER_REFERENCE,
        )

    async def test_excluded_occurrence_of_the_covered_track_still_counts(
        self, db_session: AsyncSession
    ) -> None:
        """The covered track's excluded occurrence of a Product that the
        other track lacks keeps it from being covered; without it, the
        remaining Product would be covered."""
        seed = GitSeed(db_session)
        ticket = await seed.ticket()
        shared, own_only = await seed.product(), await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[shared])
        await seed.occurrence(track, own_only, excluded=True)
        await seed.track(ticket, OTHER_REFERENCE, products=[shared])

        assert (await _snapshot(db_session, track)).sources == (REFERENCE,)

    async def test_fix_only_in_the_covering_codestream_counts(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The covering track is settled and not selected; its codestream
        is still a source of the covered track."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        covering = await seed.track(
            ticket,
            OTHER_REFERENCE,
            products=[product, await seed.product()],
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )
        await seed.commit()
        fake.observed(entry("unrelated"))
        fake.observed(
            *fixes(track.cve, 1),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )

        outcomes = await reconcile(fake, [track, covering])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 1
        )

    async def test_own_codestream_without_the_package_is_covered(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        covering = await seed.track(ticket, OTHER_REFERENCE, products=[product])
        await seed.commit()
        cs_commit = commit("own")
        fake.lookup(REFERENCE)
        fake.branch(CODESTREAM_REPO, BRANCH, cs_commit)
        fake.absent_entry(CODESTREAM_REPO, PACKAGE, cs_commit)
        fake.observed(
            *fixes(track.cve, 2),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track, covering])

        assert kinds(outcomes) == {track.id: "updated", covering.id: "updated"}
        for each in (track, covering):
            assert await track_state(world, each) == _state(
                PackageStatus.FIXED, DeliveryStatus.RELEASED, 2
            )
        assert logged(logs, SOURCE_UNOBSERVABLE) == [
            source_unobservable(REFERENCE, PACKAGE, 2, "package_absent")
        ]

    async def test_no_covering_track_uses_only_the_own_codestream(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        track = await seed.track(ticket, REFERENCE, products=[await seed.product()])
        await seed.track(ticket, OTHER_REFERENCE, products=[await seed.product()])
        await seed.commit()
        fake.observed(entry("unrelated"))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert smelt(OTHER_REFERENCE) not in fake.urls


# ---------------------------------------------------------------------------
# 2. Codestream location outcomes and hosts
# ---------------------------------------------------------------------------


class TestCodestreamLocation:
    async def test_unknown_codestream_is_an_unobservable_no_op(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world, delivery_status=DeliveryStatus.IN_PROGRESS)
        fake.unknown(REFERENCE)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert fake.urls == [smelt(REFERENCE)]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )
        assert own(logs) == [
            source_unobservable(REFERENCE, PACKAGE, 1, "codestream_unknown"),
            run_completed(1, no_op=1),
        ]

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param(None, id="missing"),
            pytest.param("", id="empty"),
            pytest.param(
                "https://other.example.test/fictional-products/SLFO#b", id="host"
            ),
            pytest.param(
                "https://src.suse.de:8443/fictional-products/SLFO#b", id="port"
            ),
            pytest.param("https://src.suse.de/fictional-products/SLFO", id="no-branch"),
        ],
    )
    async def test_unsupported_location_is_unobservable_without_a_request(
        self, world: GitWorld, fake: FakeGit, url: str | None
    ) -> None:
        track = await _one(world)
        fake.lookup(REFERENCE, url=url)

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert fake.urls == [smelt(REFERENCE)]
        assert logged(logs, SOURCE_UNOBSERVABLE) == [
            source_unobservable(REFERENCE, PACKAGE, 1, "unsupported_repository")
        ]

    @pytest.mark.parametrize(
        "submodule_url",
        [
            pytest.param("https://other.example.test/fictional-pool/x", id="host"),
            pytest.param("../../../../fictional-pool/x", id="above-origin"),
            pytest.param("git@src.suse.de:fictional-pool/x.git", id="scp"),
        ],
    )
    async def test_unsupported_submodule_address_sends_no_request_there(
        self, world: GitWorld, fake: FakeGit, submodule_url: str
    ) -> None:
        track = await _one(world)
        cs_commit = commit("cs")
        fake.lookup(REFERENCE)
        fake.branch(CODESTREAM_REPO, BRANCH, cs_commit)
        fake.submodule_entry(
            CODESTREAM_REPO, PACKAGE, cs_commit, target=commit("x"), url=submodule_url
        )

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert fake.urls == [
            smelt(REFERENCE),
            branch_url(CODESTREAM_REPO, BRANCH),
            entry_url(CODESTREAM_REPO, PACKAGE, cs_commit),
        ]
        assert logged(logs, SOURCE_UNOBSERVABLE) == [
            source_unobservable(REFERENCE, PACKAGE, 1, "unsupported_repository")
        ]

    async def test_every_request_goes_to_smelt_or_src_suse_de_with_the_token_only_there(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        await seed.track(ticket, OTHER_REFERENCE, products=[product])
        await seed.commit()
        source = fake.observed(*fixes(track.cve, 1))
        fake.lookup(OTHER_REFERENCE, url="https://other.example.test/fictional/x#b")
        fake.open_pulls(source, fake.pr(source, 5, head=fixes(track.cve, 1), base=()))

        await reconcile(fake, [track])

        hosts = {request.url.host for request in fake.requests}
        assert hosts == {SMELT_HOST, GIT_HOST}
        for request in fake.requests:
            if request.url.host == GIT_HOST:
                assert str(request.url).startswith(f"{API_URL}/")
                assert request.headers["authorization"] == f"token {TEST_TOKEN}"
            else:
                assert "authorization" not in request.headers
                assert TEST_TOKEN not in str(request.url)

    async def test_changed_location_is_read_again_by_the_next_invocation(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world)
        fake.observed(entry("unrelated"))

        assert kinds(await reconcile(fake, [track])) == {track.id: "no_op"}

        moved = fake.observed(
            *fixes(track.cve, 1),
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )

        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert fake.count(smelt(REFERENCE)) == 2
        assert fake.count(branch_url(OTHER_CODESTREAM_REPO, OTHER_BRANCH)) == 1
        assert pulls_url(moved.repository, OTHER_BRANCH, "open") in fake.urls
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 1
        )


# ---------------------------------------------------------------------------
# 8. Derivation
# ---------------------------------------------------------------------------


class TestDerivation:
    @pytest.mark.parametrize(
        ("fix_count", "states", "expected"),
        [
            (1, [], DeliveryStatus.RELEASED),
            (2, [GitPullRequestState.CLOSED], DeliveryStatus.RELEASED),
            (0, [GitPullRequestState.OPEN], DeliveryStatus.IN_PROGRESS),
            (0, [GitPullRequestState.MERGED], DeliveryStatus.IN_PROGRESS),
            (0, [GitPullRequestState.CLOSED], DeliveryStatus.PENDING),
            (0, [], DeliveryStatus.PENDING),
        ],
    )
    def test_delivery_rule(
        self,
        fix_count: int,
        states: list[GitPullRequestState],
        expected: DeliveryStatus,
    ) -> None:
        rows = [
            PullRequestRow(
                pull_request_type=GitPullRequestType.PACKAGE,
                repository=PACKAGE_REPO,
                number=n + 1,
                state=state,
                upstream_created_at=PR_CREATED_UTC,
                upstream_closed_at=None,
            )
            for n, state in enumerate(states)
        ]
        assert derive_delivery_status(fix_count, rows) is expected

    @pytest.mark.parametrize(
        ("fix_count", "evidence", "expected"),
        [(0, None, False), (1, None, True), (1, 1, False), (2, 1, True), (1, 2, False)],
    )
    def test_affectedness_rule(
        self, fix_count: int, evidence: int | None, expected: bool
    ) -> None:
        assert requests_fixed(fix_count, evidence) is expected

    async def test_fix_from_pending_applies_both_forward_transitions(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world)
        fake.observed(*fixes(track.cve, 2), entry("other"))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 2
        )

    async def test_open_pull_request_without_fix_is_in_progress(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 7, head=fixes(track.cve, 1), base=()))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "created"}
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )
        assert await rows_of(world, track) == [row(7)]

    async def test_merged_pull_request_before_the_codestream_fix_is_in_progress(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """A stored open row that has merged; the codestream changelog does
        not name the CVE yet."""
        seed = GitSeed(world.session, world)
        track = await seed.track(
            await seed.ticket(), delivery_status=DeliveryStatus.IN_PROGRESS
        )
        await seed.row(track, 7)
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.pr(source, 7, state="merged", serve=True)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await rows_of(world, track) == [row(7, state=GitPullRequestState.MERGED)]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )

    async def test_closed_pull_request_returns_to_pending_after_a_complete_observation(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        track = await seed.track(
            await seed.ticket(), delivery_status=DeliveryStatus.IN_PROGRESS
        )
        await seed.row(track, 7)
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.pr(source, 7, state="closed", serve=True)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await rows_of(world, track) == [row(7, state=GitPullRequestState.CLOSED)]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.PENDING
        )

    async def test_no_regression_to_pending_without_a_complete_observation(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """One observed source without progress, one failed source: the
        track keeps `IN_PROGRESS` and its row."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket,
            REFERENCE,
            products=[product],
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.row(track, 7)
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        fake.observed(entry("unrelated"))
        fake.add(smelt(OTHER_REFERENCE), http_status(503))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "failed"}
        assert await rows_of(world, track) == [row(7)]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )

    async def test_released_is_irreversible(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The changelog no longer names the CVE and no pull request is
        open: `RELEASED` stays, the affectedness too."""
        track = await _one(
            world,
            status=PackageStatus.AFFECTED,
            delivery_status=DeliveryStatus.RELEASED,
        )
        fake.observed(entry("unrelated"))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await track_state(world, track) == _state(
            PackageStatus.AFFECTED, DeliveryStatus.RELEASED
        )

    async def test_unknown_source_keeps_its_open_pull_request_and_drops_a_stale_one(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The covering codestream is unknown. Stored #8 targets another
        branch, so it can belong to the unknown source: kept, and it keeps
        `IN_PROGRESS`. Stored #5 targets the observed source and no longer
        adds an entry: deleted."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket,
            REFERENCE,
            products=[product],
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.row(track, 5)
        await seed.row(track, 8)
        await seed.track(ticket, OTHER_REFERENCE, products=[product])
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.unknown(OTHER_REFERENCE)
        stale = fake.pr(source, 5, head=(entry("other"),), base=(), serve=True)
        fake.open_pulls(source, stale)
        fake.pr(source, 8, base_branch=OTHER_BRANCH, serve=True)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes)[track.id] == "updated"
        assert await rows_of(world, track) == [row(8)]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )

    async def test_absent_package_beside_an_observed_source_is_complete(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """`package_absent` holds no evidence: the observed source alone
        returns the track to `PENDING`."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket,
            REFERENCE,
            products=[product],
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.row(track, 7)
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        cs_commit = commit("other")
        fake.lookup(OTHER_REFERENCE, repository=OTHER_CODESTREAM_REPO)
        fake.branch(OTHER_CODESTREAM_REPO, BRANCH, cs_commit)
        fake.absent_entry(OTHER_CODESTREAM_REPO, PACKAGE, cs_commit)
        fake.pr(source, 7, state="closed", serve=True)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.PENDING
        )

    @pytest.mark.parametrize(
        ("status", "expected", "evidence"),
        [
            (PackageStatus.ANALYSIS, PackageStatus.FIXED, 1),
            (PackageStatus.AFFECTED, PackageStatus.FIXED, 1),
            (PackageStatus.FIXED, PackageStatus.FIXED, 1),
            (PackageStatus.NOT_AFFECTED, PackageStatus.NOT_AFFECTED, None),
            (PackageStatus.WONT_FIX, PackageStatus.WONT_FIX, None),
        ],
    )
    async def test_affectedness_with_a_fix_for_every_status(
        self,
        world: GitWorld,
        fake: FakeGit,
        status: PackageStatus,
        expected: PackageStatus,
        evidence: int | None,
    ) -> None:
        """`FIXED` replaces only `ANALYSIS` and `AFFECTED`, with one system
        `track_status_changed`; a final status is unchanged without an
        event (`FIXED` itself and the protected no-op), and only a `FIXED`
        track stores the count."""
        track = await _one(world, status=status)
        fake.observed(*fixes(track.cve, 1))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            expected, DeliveryStatus.RELEASED, evidence
        )
        changed = status in (PackageStatus.ANALYSIS, PackageStatus.AFFECTED)
        assert await events_of(world, track.ticket_id) == (
            [track.fixed_event(status)] if changed else []
        )

    async def test_fix_count_is_the_highest_count_of_the_observed_sources(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """Two tracks with the same Products cover each other; their
        codestreams name the CVE in 2 and 3 entries. The stored count is 3,
        not the sum 5 (Evidence: "The counts are not added")."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        first = await seed.track(ticket, REFERENCE, products=[product])
        second = await seed.track(ticket, OTHER_REFERENCE, products=[product])
        await seed.commit()
        fake.observed(*fixes(first.cve, 2))
        fake.observed(
            *fixes(first.cve, 3, label="other"),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )

        outcomes = await reconcile(fake, [first, second])

        assert kinds(outcomes) == {first.id: "updated", second.id: "updated"}
        for track in (first, second):
            assert await track_state(world, track) == _state(
                PackageStatus.FIXED, DeliveryStatus.RELEASED, 3
            )

    async def test_change_of_only_the_fix_evidence_count_is_a_committed_no_op(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(
            world,
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=None,
        )
        # Selected only because of an open pull request row.
        seed = GitSeed(world.session, world)
        await seed.row(track, 3)
        await seed.commit()
        source = fake.observed(*fixes(track.cve, 2))
        fake.open_pulls(source, fake.pr(source, 3, head=fixes(track.cve, 2), base=()))
        fake.search(source, 3)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 2
        )
        assert await events_of(world, track.ticket_id) == []


# ---------------------------------------------------------------------------
# 9. Correction by an analyst (Fix Evidence Count)
# ---------------------------------------------------------------------------


class TestCorrection:
    async def test_correction_after_a_detected_fixed_is_kept(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The detector set `FIXED` with count 1; an analyst returned the
        track to `AFFECTED`; the unchanged changelog does not undo it."""
        track = await _one(world)
        fake.observed(*fixes(track.cve, 1))
        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        await _correct(world, track, PackageStatus.AFFECTED)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await track_state(world, track) == _state(
            PackageStatus.AFFECTED, DeliveryStatus.RELEASED, 1
        )

    async def test_correction_after_an_observed_administrator_fixed_is_kept(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """An administrator set `FIXED`; the detector observed count 1 and
        stored it; an analyst's correction to `AFFECTED` is kept."""
        seed = GitSeed(world.session, world)
        track = await seed.track(
            await seed.ticket(),
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.commit()
        fake.observed(*fixes(track.cve, 1))
        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert (await track_state(world, track)).fix_evidence_count == 1
        await _correct(world, track, PackageStatus.AFFECTED)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert (await track_state(world, track)).status == PackageStatus.AFFECTED.value

    async def test_second_entry_observed_while_fixed_does_not_undo_it(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world)
        source = fake.observed(*fixes(track.cve, 1))
        await reconcile(fake, [track])
        # A second entry lands while the track is FIXED (selected through an
        # open pull request row).
        seed = GitSeed(world.session, world)
        await seed.row(track, 4)
        await seed.commit()
        fake.state(source.repository, source.commit, *fixes(track.cve, 2))
        fake.open_pulls(source, fake.pr(source, 4, head=fixes(track.cve, 2), base=()))
        fake.search(source, 4)
        await reconcile(fake, [track])
        assert (await track_state(world, track)).fix_evidence_count == 2
        await _correct(world, track, PackageStatus.AFFECTED)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert (await track_state(world, track)).status == PackageStatus.AFFECTED.value

    async def test_higher_fix_count_sets_fixed_again(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(
            world,
            status=PackageStatus.AFFECTED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=1,
        )
        fake.observed(*fixes(track.cve, 2))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 2
        )
        assert await events_of(world, track.ticket_id) == [
            track.fixed_event(PackageStatus.AFFECTED)
        ]

    @pytest.mark.parametrize(
        ("covering_count", "kind", "expected"),
        [
            (2, "no_op", _state(PackageStatus.AFFECTED, DeliveryStatus.RELEASED, 2)),
            (1, "no_op", _state(PackageStatus.AFFECTED, DeliveryStatus.RELEASED, 2)),
            (3, "updated", _state(PackageStatus.FIXED, DeliveryStatus.RELEASED, 3)),
        ],
        ids=["same", "lower", "higher"],
    )
    async def test_new_covering_codestream_sets_fixed_only_with_a_higher_count(
        self,
        world: GitWorld,
        fake: FakeGit,
        covering_count: int,
        kind: str,
        expected: TrackState,
    ) -> None:
        """The stored count is 2 and the own codestream names the CVE once.
        The fix count is the highest count of the sources, not their sum:
        with the same count 2 it is 2 (a sum of 3 would wrongly set
        `FIXED`), with 1 it stays 2, and with 3 it is 3."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket,
            REFERENCE,
            products=[product],
            status=PackageStatus.AFFECTED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=2,
        )
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        fake.observed(*fixes(track.cve, 1))
        fake.observed(
            *fixes(track.cve, covering_count, label="covering"),
            entry("unrelated"),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: kind}
        assert await track_state(world, track) == expected

    @pytest.mark.parametrize(
        "final", [PackageStatus.NOT_AFFECTED, PackageStatus.WONT_FIX]
    )
    async def test_track_returned_from_a_final_non_fixed_status_becomes_fixed(
        self, world: GitWorld, fake: FakeGit, final: PackageStatus
    ) -> None:
        """No count is stored for `NOT_AFFECTED`/`WONT_FIX`, so the evidence
        still applies after the return to `AFFECTED`."""
        track = await _one(world, status=final)
        fake.observed(*fixes(track.cve, 1))
        await reconcile(fake, [track])
        assert await track_state(world, track) == _state(final, DeliveryStatus.RELEASED)
        await _correct(world, track, PackageStatus.AFFECTED)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 1
        )

    async def test_user_attributed_changes_never_write_the_fix_evidence_count(
        self, world: GitWorld
    ) -> None:
        """package-service.md (Architectural Test Requirement: Git track
        release composition): an analyst's `AFFECTED` correction and an
        administrator's forced `FIXED` keep the stored count."""
        track = await _one(
            world,
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=2,
        )
        analyst = await world.user(role=Role.VULNERABILITY_ANALYST)
        admin = await world.user(role=Role.ADMIN)

        await _correct(world, track, PackageStatus.AFFECTED, actor=analyst)

        assert await track_state(world, track) == _state(
            PackageStatus.AFFECTED, DeliveryStatus.RELEASED, 2
        )

        await _correct(world, track, PackageStatus.FIXED, actor=admin, force=True)

        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 2
        )
        changes = [
            (event.user_id, event.old_value, event.new_value)
            for event in await events_of(world, track.ticket_id)
            if event.event_type == TRACK_STATUS_CHANGED
        ]
        assert changes == [
            (analyst.id, PackageStatus.FIXED.value, PackageStatus.AFFECTED.value),
            (admin.id, PackageStatus.AFFECTED.value, PackageStatus.FIXED.value),
        ]


async def _correct(
    world: GitWorld,
    track: GitTrack,
    status: PackageStatus,
    *,
    actor: User | None = None,
    force: bool = False,
) -> None:
    """A committed user-attributed status change outside the detector,
    through `package_service.set_track_status()`: by `actor`, or by a new
    Vulnerability Analyst (`manage_packages`); `force` is the
    administrator's `admin_ticket_ops` marker."""
    if actor is None:
        actor = await world.user(role=Role.VULNERABILITY_ANALYST)
    session = await world.open_session()
    result = await package_service.set_track_status(
        session,
        ticket_id=track.ticket_id,
        package_id=track.package_id,
        track_id=track.id,
        status=status,
        acting_user_id=actor.id,
        caller=TicketCaller.authenticated(actor.id, Scope.ALL),
        force=force,
    )
    await session.commit()
    assert result.outcome is package_service.MutationOutcome.CHANGED


# ---------------------------------------------------------------------------
# 13. Reuse
# ---------------------------------------------------------------------------


class TestReuse:
    async def test_each_upstream_state_is_read_once_for_several_tracks(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """Two Tickets with different CVEs on the same package and
        codestream, a third package on the same codestream, and one open
        pull request that both Tickets' tracks compare."""
        seed = GitSeed(world.session, world)
        first = await seed.track(await seed.ticket())
        second = await seed.track(await seed.ticket())
        third = await seed.track(await seed.ticket(), package_name=SIBLING_PACKAGE)
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.observed(entry("unrelated"), package=SIBLING_PACKAGE, lookup=False)
        item = fake.pr(source, 6, head=fixes(first.cve, 1), base=())
        fake.open_pulls(source, item)
        fake.search(source, 6)

        outcomes = await reconcile(fake, [first, second, third])

        assert kinds(outcomes) == {
            first.id: "created",
            second.id: "no_op",
            third.id: "no_op",
        }
        assert len(fake.urls) == len(set(fake.urls)), fake.urls
        assert fake.count(smelt(REFERENCE)) == 1
        assert fake.count(branch_url(CODESTREAM_REPO, BRANCH)) == 1

    async def test_stored_pull_request_of_two_tickets_is_read_once(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The tracks of two Tickets on the same package and codestream each
        store #6 as `open`; it has merged since. Step 3 reads it once, and
        both rows become `merged`."""
        seed = GitSeed(world.session, world)
        tracks = [
            await seed.track(
                await seed.ticket(), delivery_status=DeliveryStatus.IN_PROGRESS
            )
            for _ in range(2)
        ]
        for track in tracks:
            await seed.row(track, 6)
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.pr(source, 6, state="merged", head=None, base=None, serve=True)

        outcomes = await reconcile(fake, tracks)

        assert kinds(outcomes) == {track.id: "updated" for track in tracks}
        assert fake.count(pull_url(PACKAGE_REPO, 6)) == 1
        for track in tracks:
            assert await rows_of(world, track) == [
                row(6, state=GitPullRequestState.MERGED)
            ]
            assert await track_state(world, track) == _state(
                PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
            )
        assert len(fake.urls) == len(set(fake.urls)), fake.urls

    async def test_one_failed_read_fails_each_dependent_track_once(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        first = await seed.track(await seed.ticket())
        second = await seed.track(await seed.ticket())
        other = await seed.track(await seed.ticket(), package_name=SIBLING_PACKAGE)
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.observed(entry("unrelated"), package=SIBLING_PACKAGE, lookup=False)
        fake.add(
            listing_url(source.repository, source.commit),
            http_status(500),
        )

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [first, second, other])

        assert kinds(outcomes) == {
            first.id: "failed",
            second.id: "failed",
            other.id: "no_op",
        }
        assert fake.count(listing_url(source.repository, source.commit)) == 1
        failed = [log for log in logs if log["event"].endswith("track_failed")]
        assert sorted(log["track_id"] for log in failed) == sorted(
            [str(first.id), str(second.id)]
        )
        assert {log["http_status"] for log in failed} == {500}

    async def test_sha256_codestream_and_package_commits(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _one(world)
        fake.observed(
            *fixes(track.cve, 1),
            codestream_commit=commit256("cs"),
            package_commit=commit256("pkg"),
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert listing_url(PACKAGE_REPO, commit256("pkg")) in fake.urls


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


class TestAudit:
    async def test_effective_fixed_precedes_the_resulting_status_change(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The last non-final track of an `Analyzed` Ticket with an assessed
        CVE and released Products becomes `FIXED`: one system
        `track_status_changed`, then the system `status_change` to
        `Resolved`."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket(TicketStatus.ANALYZED, assessed=True)
        track = await seed.track(ticket, status=PackageStatus.AFFECTED)
        await seed.occurrence(track, await seed.product(), released_at=RELEASED_AT)
        await seed.commit()
        fake.observed(*fixes(track.cve, 1))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await events_of(world, ticket.id) == [
            track.fixed_event(PackageStatus.AFFECTED),
            status_event(TicketStatus.ANALYZED.value, TicketStatus.RESOLVED.value),
        ]
        assert await ticket_status(world, ticket.id) == TicketStatus.RESOLVED.value

    async def test_rows_delivery_and_fix_evidence_count_create_no_event(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """A final `NOT_AFFECTED` track: rows inserted, delivery to
        `RELEASED`, no status change; an `ANALYSIS` track whose pull
        request opens: row and delivery only."""
        seed = GitSeed(world.session, world)
        final = await seed.track(await seed.ticket(), status=PackageStatus.NOT_AFFECTED)
        progress = await seed.track(await seed.ticket(), package_name=SIBLING_PACKAGE)
        await seed.commit()
        source = fake.observed(*fixes(final.cve, 1))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(final.cve, 1), base=()))
        fake.search(source, 2)
        sibling = fake.observed(
            entry("unrelated"), package=SIBLING_PACKAGE, lookup=False
        )
        fake.open_pulls(
            sibling, fake.pr(sibling, 3, head=fixes(progress.cve, 1), base=())
        )
        fake.search(sibling, 3)

        outcomes = await reconcile(fake, [final, progress])

        assert kinds(outcomes) == {final.id: "created", progress.id: "created"}
        for track in (final, progress):
            assert await events_of(world, track.ticket_id) == []
        assert await track_state(world, final) == _state(
            PackageStatus.NOT_AFFECTED, DeliveryStatus.RELEASED
        )


# ---------------------------------------------------------------------------
# 17. Privacy
# ---------------------------------------------------------------------------


class TestPrivacy:
    async def test_no_personal_data_changelog_text_or_token_in_rows_or_logs(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        seed = GitSeed(world.session, world)
        fixed = await seed.track(await seed.ticket())
        failing = await seed.track(await seed.ticket(), package_name=SIBLING_PACKAGE)
        await seed.commit()
        source = fake.observed(*fixes(fixed.cve, 1))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(fixed.cve, 1), base=()))
        fake.search(
            source,
            2,
            fake.codestream_pr(source, 40, names=[2]),
        )
        sibling = fake.observed(
            entry("unrelated"), package=SIBLING_PACKAGE, lookup=False
        )
        fake.add(
            pulls_url(sibling.repository, BRANCH, "open"),
            raw_response(f"{MAINTAINER_EMAIL} {TEST_TOKEN}".encode(), status=403),
        )

        with capture_logs() as logs:
            outcomes = await reconcile(fake, [fixed, failing])

        assert kinds(outcomes) == {fixed.id: "created", failing.id: "failed"}
        stored = await rows_of(world, fixed)
        assert [(r.pull_request_type, r.repository, r.number) for r in stored] == [
            ("package", PACKAGE_REPO, 2),
            ("codestream", CODESTREAM_REPO, 40),
        ]
        rendered = repr(logs) + repr(stored)
        for secret in (
            TEST_TOKEN,
            MAINTAINER_EMAIL,
            "Fictional Maintainer",
            CHANGELOG_MARKER,
            PR_TITLE,
            PR_BODY,
        ):
            assert secret not in rendered
        assert pull_url(PACKAGE_REPO, 2) not in rendered
