"""Tests for the pull requests of a Git track
(backend/app/services/packages/git_track_release.py, `_observe()` through
`reconcile_git_track_releases()`).

Owning specification: docs/features/packages/git-track-release-detection.md
(Evidence: Pull Requests steps 1 to 4 and the unserved-commit rule; Data
Model: GitTrackPullRequest; External Contract: Search, HTTP 404; Known
Limitations; Testing Requirement 6).

Every test commits through its own sessions (a `GitWorld`, deleted at
teardown) and is served by `FakeGit`; the reconciliation's
`async_session_factory` is `UnitSessions` over `real_session_factory`.
Unless a test states otherwise, a track is an `ANALYSIS`/`PENDING` Git
track of `REFERENCE` (a submodule package in `fictional-pool`) created at
`TRACK_CREATED`, below its own `Analysis` Ticket. Pull request `head`
and `base` name the changelog entries at the head commit and the merge
base. All data is fictional.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.enums import (
    DeliveryStatus,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
)
from app.services import package_service, task_publication
from tests.support.git_track_release import (
    BRANCH,
    CODESTREAM_REPO,
    OTHER_BRANCH,
    OTHER_CODESTREAM_REPO,
    OTHER_REFERENCE,
    PACKAGE,
    POOL,
    PR_CLOSED_UTC,
    REFERENCE,
    TRACK_CREATED,
    FakeGit,
    GitSeed,
    GitTrack,
    GitWorld,
    commit,
    entry,
    fixes,
    http_status,
    install_settings,
    install_units,
    kinds,
    listing_url,
    pull_url,
    reconcile,
    row,
    rows_of,
    search_url,
    track_state,
)
from tests.support.ibs_product_release import Publish, UnitSessions
from tests.support.suse_git import search_item
from tests.support.ticket_mutations import EVAL

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

PACKAGE_REPO = f"{POOL}/{PACKAGE}"
OPEN = GitPullRequestState.OPEN
MERGED = GitPullRequestState.MERGED
CLOSED = GitPullRequestState.CLOSED
CODESTREAM = GitPullRequestType.CODESTREAM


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


async def _track(
    world: GitWorld, *rows: tuple[int, dict[str, Any]], **kwargs: Any
) -> GitTrack:
    """One committed track below its own Ticket with stored `rows`
    (`(number, row fields)`)."""
    seed = GitSeed(world.session, world)
    track = await seed.track(await seed.ticket(), **kwargs)
    for number, fields in rows:
        await seed.row(track, number, **fields)
    await seed.commit()
    return track


# ---------------------------------------------------------------------------
# Step 1: open pull requests
# ---------------------------------------------------------------------------


class TestOpenPullRequests:
    async def test_adding_an_entry_counts_and_older_entries_do_not(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """#1 adds the first entry, #2 only carries the older one, #3 adds
        a second entry for the same CVE, #4 is a draft."""
        track = await _track(world)
        cve = track.cve
        source = fake.observed(entry("unrelated"))
        first = fixes(cve, 1, label="first")
        second = fixes(cve, 1, label="second")
        draft = fake.pr(source, 4, head=first, base=())
        draft.update(draft=True, title="WIP: Fictional draft")
        fake.open_pulls(
            source,
            fake.pr(source, 1, head=first, base=()),
            fake.pr(source, 2, head=(*first, entry("other")), base=first),
            fake.pr(source, 3, head=(*first, *second), base=first),
            draft,
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "created"}
        assert await rows_of(world, track) == [row(1), row(3), row(4)]
        assert (await track_state(world, track)).delivery_status == (
            DeliveryStatus.IN_PROGRESS.value
        )

    async def test_another_base_branch_is_ignored(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(
            source,
            fake.pr(source, 1, head=fixes(track.cve, 1), base=(), base_branch="other"),
        )

        assert kinds(await reconcile(fake, [track])) == {track.id: "no_op"}
        assert await rows_of(world, track) == []

    async def test_pull_request_of_another_repository_is_ignored(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(
            source,
            fake.pr(
                source,
                1,
                head=fixes(track.cve, 1),
                base=(),
                repository=f"{POOL}/elsewhere",
            ),
        )

        assert kinds(await reconcile(fake, [track])) == {track.id: "no_op"}
        assert await rows_of(world, track) == []

    async def test_new_head_commit_without_the_cve_deletes_the_row(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world, (5, {}), delivery_status=DeliveryStatus.IN_PROGRESS)
        source = fake.observed(entry("unrelated"))
        updated = fake.pr(source, 5, head=(entry("rewritten"),), base=(), serve=True)
        fake.open_pulls(source, updated)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await rows_of(world, track) == []
        assert (await track_state(world, track)).delivery_status == (
            DeliveryStatus.PENDING.value
        )

    async def test_reopened_pull_request_becomes_open_again(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world, (5, {"state": CLOSED}))
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 5, head=fixes(track.cve, 1), base=()))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await rows_of(world, track) == [row(5)]

    async def test_two_sources_keep_the_pull_request_of_the_other_source(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """Stored #5 targets the covering source's branch: the own source
        does not list it, the covering one does, so it is kept."""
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
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        fake.observed(entry("unrelated"))
        other = fake.observed(
            entry("unrelated"),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
        )
        fake.open_pulls(other, fake.pr(other, 5, head=fixes(track.cve, 1), base=()))

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await rows_of(world, track) == [row(5)]
        assert pull_url(PACKAGE_REPO, 5) not in fake.urls


class TestUnservedCommit:
    @pytest.mark.parametrize("which", ["head", "base"])
    async def test_open_pull_request_without_a_row_is_not_recorded(
        self, world: GitWorld, fake: FakeGit, which: str
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        item = fake.pr(
            source,
            5,
            head=None if which == "head" else fixes(track.cve, 1),
            base=None if which == "base" else (),
        )
        ref = item["head"]["sha"] if which == "head" else item["merge_base"]
        fake.add(listing_url(PACKAGE_REPO, ref), http_status(404))
        fake.open_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await rows_of(world, track) == []

    async def test_open_pull_request_with_a_row_is_kept(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The comparison is not possible: the open row is kept without
        reading the pull request by number, and `IN_PROGRESS` stays."""
        track = await _track(world, (5, {}), delivery_status=DeliveryStatus.IN_PROGRESS)
        source = fake.observed(entry("unrelated"))
        item = fake.pr(source, 5, head=None)
        fake.add(listing_url(PACKAGE_REPO, item["head"]["sha"]), http_status(404))
        fake.open_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await rows_of(world, track) == [row(5)]
        assert pull_url(PACKAGE_REPO, 5) not in fake.urls

    async def test_merged_pull_request_is_not_recorded_and_the_track_progresses(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(*fixes(track.cve, 1))
        item = fake.pr(source, 9, state="merged", head=None)
        fake.add(listing_url(PACKAGE_REPO, item["head"]["sha"]), http_status(404))
        fake.closed_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        assert await rows_of(world, track) == []
        assert (await track_state(world, track)).delivery_status == (
            DeliveryStatus.RELEASED.value
        )

    async def test_other_failure_of_the_head_commit_fails_the_track(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        item = fake.pr(source, 5, head=None)
        fake.add(listing_url(PACKAGE_REPO, item["head"]["sha"]), http_status(502))
        fake.open_pulls(source, item)

        assert kinds(await reconcile(fake, [track])) == {track.id: "failed"}


class TestPackageDirectoryAtAPullRequestCommit:
    """In a package directory, a pull request commit at which the package
    is not a directory makes the comparison impossible (Pull Requests)."""

    @pytest.mark.parametrize("which", ["head", "base"])
    @pytest.mark.parametrize("form", ["submodule", "absent", "other"])
    async def test_open_pull_request_without_a_row_is_not_recorded(
        self, world: GitWorld, fake: FakeGit, which: str, form: str
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"), layout="directory")
        item = fake.pr(
            source,
            12,
            head=None if which == "head" else fixes(track.cve, 1),
            base=None if which == "base" else (),
        )
        ref = item["head"]["sha"] if which == "head" else item["merge_base"]
        if form == "submodule":
            fake.submodule_entry(
                CODESTREAM_REPO,
                PACKAGE,
                ref,
                target=commit("fictional-target"),
                url=f"../../{PACKAGE_REPO}",
            )
        elif form == "absent":
            fake.absent_entry(CODESTREAM_REPO, PACKAGE, ref)
        else:
            fake.other_entry(CODESTREAM_REPO, PACKAGE, ref)
        fake.open_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await rows_of(world, track) == []
        assert not any("/raw/" in url and ref in url for url in fake.urls)

    async def test_open_pull_request_with_a_row_is_kept(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(
            world,
            (12, {"repository": CODESTREAM_REPO, "pull_request_type": CODESTREAM}),
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        source = fake.observed(entry("unrelated"), layout="directory")
        item = fake.pr(source, 12, head=None)
        fake.submodule_entry(
            CODESTREAM_REPO,
            PACKAGE,
            item["head"]["sha"],
            target=commit("fictional-target"),
            url=f"../../{PACKAGE_REPO}",
        )
        fake.open_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "no_op"}
        assert await rows_of(world, track) == [
            row(12, repository=CODESTREAM_REPO, pull_request_type=CODESTREAM)
        ]
        assert pull_url(CODESTREAM_REPO, 12) not in fake.urls

    async def test_fix_in_the_codestream_still_releases_the_track(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The live case: an open pull request turns the package into a
        submodule, while the codestream changelog already names the CVE."""
        track = await _track(world)
        source = fake.observed(*fixes(track.cve, 1), layout="directory")
        item = fake.pr(source, 12, head=None, base=None)
        fake.submodule_entry(
            CODESTREAM_REPO,
            PACKAGE,
            item["head"]["sha"],
            target=commit("fictional-target"),
            url=f"../../{PACKAGE_REPO}",
        )
        fake.open_pulls(source, item)

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "updated"}
        state = await track_state(world, track)
        assert state.delivery_status == DeliveryStatus.RELEASED.value
        assert state.status == PackageStatus.FIXED.value
        assert await rows_of(world, track) == []


# ---------------------------------------------------------------------------
# Step 2: merged pull requests
# ---------------------------------------------------------------------------


class TestMergedPullRequests:
    async def test_pull_request_merged_between_two_runs_is_found(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        assert kinds(await reconcile(fake, [track])) == {track.id: "no_op"}
        fake.state(source.repository, source.commit, *fixes(track.cve, 1))
        fake.closed_pulls(
            source,
            fake.pr(source, 9, state="merged", head=fixes(track.cve, 1), base=()),
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "created"}
        assert await rows_of(world, track) == [row(9, state=MERGED)]

    async def test_merge_at_or_after_the_track_creation_counts_and_before_does_not(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(*fixes(track.cve, 1))
        fix = fixes(track.cve, 1)
        fake.closed_pulls(
            source,
            fake.pr(
                source,
                1,
                state="merged",
                head=fix,
                base=(),
                closed_at=TRACK_CREATED.isoformat(),
            ),
            fake.pr(
                source,
                2,
                state="merged",
                head=fix,
                base=(),
                closed_at="2026-11-30T23:59:59+00:00",
            ),
            fake.pr(source, 3, state="closed", head=fix, base=()),
            fake.pr(source, 4, state="merged", head=(entry("other"),), base=()),
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes) == {track.id: "created"}
        assert await rows_of(world, track) == [
            row(1, state=MERGED, closed_at=TRACK_CREATED)
        ]

    @pytest.mark.parametrize(
        ("kwargs", "read"),
        [
            pytest.param({}, True, id="becomes-released-and-fixed"),
            pytest.param(
                {
                    "status": PackageStatus.FIXED,
                    "delivery_status": DeliveryStatus.PENDING,
                },
                True,
                id="becomes-released",
            ),
            pytest.param(
                {
                    "status": PackageStatus.AFFECTED,
                    "delivery_status": DeliveryStatus.RELEASED,
                },
                True,
                id="becomes-fixed",
            ),
            pytest.param(
                {
                    "status": PackageStatus.AFFECTED,
                    "delivery_status": DeliveryStatus.RELEASED,
                    "fix_evidence_count": 1,
                },
                False,
                id="corrected",
            ),
            pytest.param(
                {
                    "status": PackageStatus.NOT_AFFECTED,
                    "delivery_status": DeliveryStatus.RELEASED,
                    "rows": True,
                },
                False,
                id="final",
            ),
        ],
    )
    async def test_closed_list_is_read_only_when_the_track_changes(
        self,
        world: GitWorld,
        fake: FakeGit,
        kwargs: dict[str, Any],
        read: bool,
    ) -> None:
        stored: tuple[tuple[int, dict[str, Any]], ...] = (
            ((3, {}),) if kwargs.pop("rows", False) else ()
        )
        track = await _track(world, *stored, **kwargs)
        source = fake.observed(*fixes(track.cve, 1))
        if stored:
            fake.open_pulls(
                source, fake.pr(source, 3, head=fixes(track.cve, 1), base=())
            )

        await reconcile(fake, [track])

        closed = f"/pulls?state=closed&base_branch={BRANCH}"
        assert any(closed in url for url in fake.urls) is read

    async def test_pull_request_is_not_read_without_a_fix(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        fake.observed(entry("unrelated"))

        await reconcile(fake, [track])

        assert not any("state=closed" in url for url in fake.urls)


# ---------------------------------------------------------------------------
# Step 3: stored pull requests
# ---------------------------------------------------------------------------


class TestStoredPullRequests:
    @pytest.mark.parametrize(
        ("state", "expected"),
        [("merged", MERGED), ("closed", CLOSED)],
    )
    async def test_merged_or_closed_pull_request_updates_its_row(
        self,
        world: GitWorld,
        fake: FakeGit,
        state: Any,
        expected: GitPullRequestState,
    ) -> None:
        track = await _track(world, (5, {}))
        source = fake.observed(entry("unrelated"))
        fake.pr(source, 5, state=state, serve=True)

        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert await rows_of(world, track) == [
            row(5, state=expected, closed_at=PR_CLOSED_UTC)
        ]

    @pytest.mark.parametrize("code", [404, 301, 308])
    async def test_deleted_or_moved_pull_request_deletes_its_row(
        self, world: GitWorld, fake: FakeGit, code: int
    ) -> None:
        track = await _track(world, (5, {}))
        fake.observed(entry("unrelated"))
        fake.gone(PACKAGE_REPO, 5, code)

        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert await rows_of(world, track) == []

    async def test_retargeted_pull_request_deletes_its_row(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world, (5, {}))
        source = fake.observed(entry("unrelated"))
        fake.pr(source, 5, base_branch="other-branch", serve=True)

        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert await rows_of(world, track) == []

    async def test_renamed_repository_replaces_the_row_under_the_new_name(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The stored repository redirects; step 1 finds the pull request in
        the repository that the submodule now names."""
        old = f"{POOL}/fictional-package-old"
        track = await _track(world, (5, {"repository": old}))
        source = fake.observed(entry("unrelated"))
        fake.gone(old, 5, 301)
        fake.open_pulls(source, fake.pr(source, 5, head=fixes(track.cve, 1), base=()))

        assert kinds(await reconcile(fake, [track])) == {track.id: "created"}
        assert await rows_of(world, track) == [row(5)]

    async def test_unknown_source_keeps_only_rows_outside_every_observed_source(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The covering codestream is unknown. Stored open codestream #40
        targets the observed codestream (its repository and branch) and no
        longer names an open or merged package pull request: deleted.
        Stored open codestream #50 targets another codestream: it can
        belong to the unknown source, so it is kept."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket,
            REFERENCE,
            products=[product],
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.row(track, 2, state=CLOSED)
        for number, repository in ((40, CODESTREAM_REPO), (50, OTHER_CODESTREAM_REPO)):
            await seed.row(
                track, number, repository=repository, pull_request_type=CODESTREAM
            )
        await seed.track(ticket, OTHER_REFERENCE, products=[product])
        await seed.commit()
        source = fake.observed(entry("unrelated"))
        fake.unknown(OTHER_REFERENCE)
        fake.codestream_pr(source, 40, names=[2])
        fake.serve(
            fake.pr(
                source,
                50,
                repository=OTHER_CODESTREAM_REPO,
                base_branch=OTHER_BRANCH,
                head=None,
                base=None,
            )
        )

        outcomes = await reconcile(fake, [track])

        assert kinds(outcomes)[track.id] == "updated"
        assert await rows_of(world, track) == [
            row(2, state=CLOSED),
            row(50, repository=OTHER_CODESTREAM_REPO, pull_request_type=CODESTREAM),
        ]

    async def test_merged_and_closed_rows_are_never_read_or_deleted(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(
            world,
            (5, {"state": MERGED}),
            (6, {"state": CLOSED}),
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        fake.observed(entry("unrelated"))

        assert kinds(await reconcile(fake, [track])) == {track.id: "no_op"}
        assert await rows_of(world, track) == [
            row(5, state=MERGED),
            row(6, state=CLOSED),
        ]
        assert not any("/pulls/" in url for url in fake.urls)


# ---------------------------------------------------------------------------
# Step 4: codestream pull requests
# ---------------------------------------------------------------------------


class TestCodestreamPullRequests:
    async def test_open_and_merged_candidates_are_recorded(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(track.cve, 1), base=()))
        fake.search(
            source,
            2,
            fake.codestream_pr(source, 40, names=[2], state="merged"),
            fake.codestream_pr(source, 41, names=[2]),
        )

        assert kinds(await reconcile(fake, [track])) == {track.id: "created"}
        assert await rows_of(world, track) == [
            row(2),
            row(
                40,
                repository=CODESTREAM_REPO,
                pull_request_type=CODESTREAM,
                state=MERGED,
            ),
            row(41, repository=CODESTREAM_REPO, pull_request_type=CODESTREAM),
        ]

    async def test_replacement_closes_the_old_codestream_pull_request(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(
            world,
            (2, {}),
            (40, {"repository": CODESTREAM_REPO, "pull_request_type": CODESTREAM}),
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(track.cve, 1), base=()))
        fake.search(
            source,
            2,
            fake.codestream_pr(source, 40, names=[2], state="closed"),
            fake.codestream_pr(source, 41, names=[2]),
        )

        assert kinds(await reconcile(fake, [track])) == {track.id: "created"}
        assert await rows_of(world, track) == [
            row(2),
            row(
                40,
                repository=CODESTREAM_REPO,
                pull_request_type=CODESTREAM,
                state=CLOSED,
            ),
            row(41, repository=CODESTREAM_REPO, pull_request_type=CODESTREAM),
        ]

    async def test_closed_candidate_without_a_row_is_not_recorded(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(track.cve, 1), base=()))
        fake.search(
            source, 2, fake.codestream_pr(source, 40, names=[2], state="closed")
        )

        await reconcile(fake, [track])

        assert await rows_of(world, track) == [row(2)]

    async def test_similar_number_other_repository_and_base_branch_do_not_count(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """#40 names `!27`, #41 is in another codestream repository, #42
        targets another branch; #43 names the repository in other letter
        case and counts."""
        track = await _track(world)
        source = fake.observed(entry("unrelated"))
        fake.open_pulls(source, fake.pr(source, 2, head=fixes(track.cve, 1), base=()))
        fake.search(
            source,
            2,
            fake.codestream_pr(source, 40, names=[27, 20, 21]),
            search_item(
                41,
                repository="fictional-products/Other",
                body=f"PR: {PACKAGE_REPO}!2",
            ),
            fake.codestream_pr(source, 42, names=[2], base_branch="other-branch"),
            fake.codestream_pr(
                source,
                43,
                names=[2],
                body_repository="Fictional-Pool/Fictional-Package",
            ),
        )

        await reconcile(fake, [track])

        assert await rows_of(world, track) == [
            row(2),
            row(43, repository=CODESTREAM_REPO, pull_request_type=CODESTREAM),
        ]
        assert pull_url("fictional-products/Other", 41) not in fake.urls

    async def test_stale_codestream_row_is_read_again_and_deleted(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """Stored open #40 is no longer found by the search; read again it
        is open (it no longer names the package pull request)."""
        track = await _track(
            world,
            (2, {"state": MERGED}),
            (40, {"repository": CODESTREAM_REPO, "pull_request_type": CODESTREAM}),
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        source = fake.observed(entry("unrelated"))
        fake.search(source, 2)
        fake.codestream_pr(source, 40, names=[99])

        assert kinds(await reconcile(fake, [track])) == {track.id: "updated"}
        assert await rows_of(world, track) == [row(2, state=MERGED)]

    async def test_search_runs_only_for_open_or_merged_package_rows(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world, (5, {"state": CLOSED}), (6, {"state": MERGED}))
        source = fake.observed(entry("unrelated"))
        fake.search(source, 6)

        await reconcile(fake, [track])

        searches = [url for url in fake.urls if "/issues/search" in url]
        assert searches == [search_url(source.owner, PACKAGE_REPO, 6)]

    async def test_search_runs_only_in_the_source_of_the_row_repository(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        """The covering codestream holds the package under another
        repository: the row of `fictional-pool/fictional-package` is
        searched once, in the own codestream, regardless of letter case."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(ticket, REFERENCE, products=[product])
        await seed.row(
            track, 6, state=MERGED, repository="Fictional-Pool/Fictional-Package"
        )
        await seed.track(ticket, OTHER_REFERENCE, products=[product], excluded="track")
        await seed.commit()
        fake.observed(entry("unrelated"))
        other = fake.observed(
            entry("unrelated"),
            reference=OTHER_REFERENCE,
            codestream_repository=OTHER_CODESTREAM_REPO,
            branch=OTHER_BRANCH,
            repository=f"{POOL}/fictional-package-legacy",
        )
        assert other.repository != PACKAGE_REPO

        await reconcile(fake, [track])

        searches = [url for url in fake.urls if "/issues/search" in url]
        assert searches == [
            search_url("fictional-products", "Fictional-Pool/Fictional-Package", 6)
        ]

    async def test_package_in_a_directory_records_codestream_pull_requests(
        self, world: GitWorld, fake: FakeGit
    ) -> None:
        track = await _track(world)
        source = fake.observed(entry("unrelated"), layout="directory")
        fake.open_pulls(source, fake.pr(source, 12, head=fixes(track.cve, 1), base=()))

        assert kinds(await reconcile(fake, [track])) == {track.id: "created"}
        assert await rows_of(world, track) == [
            row(12, repository=CODESTREAM_REPO, pull_request_type=CODESTREAM)
        ]
        assert listing_url(
            CODESTREAM_REPO, commit(f"{CODESTREAM_REPO}!12:head"), PACKAGE
        ) in (fake.urls)
        assert not any("/issues/search" in url for url in fake.urls)
