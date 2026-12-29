"""Integration tests for the trusted observation application
`apply_git_track_observation()`
(backend/app/services/packages/git_track_release.py).

Owning specifications:

- docs/features/packages/git-track-release-detection.md (Data Model:
  GitTrackPullRequest, Fix Evidence Count; Derivation; Shared
  Reconciliation: Local Outcome steps 4 to 7, Trusted Observation
  Application; Audit; Testing Requirement 15: each `ValueError`, the three
  results, idempotency, and no network request; Requirements 9 and 11 where
  they apply to this function).
- docs/features/packages/package-service.md (`set_track_status()`: system
  caller, protected no-op on a final status; `set_track_delivery_status()`:
  the allowed transitions, both forward transitions from `PENDING` to
  `RELEASED`).
- docs/features/platform/testing-strategy.md (Service Functions;
  Concurrency Testing and Lock-Wait Observation; Audit Trail Testing).

The function never commits, so most tests run on the rolled back
`db_session`. The transaction and lock tests commit their seed through a
`GitWorld` (deleted at teardown, including its pull request rows) and apply
the observation on independent sessions. The structural test that only the
example dataset loader references the function is in
`tests/test_architecture/test_git_track_release_boundaries.py`
(`TestTrustedObservationApplication`).

Unless a test states otherwise, a track is an `ANALYSIS`/`PENDING` Git track
of `REFERENCE` below an `Analysis` Ticket with its own CVE. The package
service's evaluation date is pinned to `EVAL`. All data is fictional: CVE
identifiers `CVE-2099-NNNNNNNN`, repositories `fictional-pool/...`.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Final, cast

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    DeliveryStatus,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
    TicketStatus,
    WorkflowType,
)
from app.database import detach_post_commit_callbacks
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ticket import Ticket
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service
from app.services.packages import git_track_release
from app.services.packages.git_track_release import (
    GitTrackObservation,
    PullRequestRow,
    apply_git_track_observation,
)
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
)
from tests.support.database import assert_lock_wait
from tests.support.git_track_release import (
    PACKAGE,
    POOL,
    PR_CLOSED_UTC,
    PR_CREATED_UTC,
    GitSeed,
    GitTrack,
    GitWorld,
    Row,
    events_of,
    row,
    rows_of,
    track_state,
)
from tests.support.no_outbound import OutboundGuard
from tests.support.post_ingest_resolution import record_publications
from tests.support.ticket_mutations import (
    EVAL,
    RELEASED_AT,
    EventRow,
    status_event,
    ticket_events_by_id,
)

pytestmark = pytest.mark.integration

pytest_plugins = ["tests.support.no_outbound_fixtures"]
"""Provides the `no_outbound` guard."""

Factory = Callable[[], Awaitable[AsyncSession]]

REPO: Final = f"{POOL}/{PACKAGE}"
OTHER_REPO: Final = f"{POOL}/fictional-other"
WAIT: Final = 5

OPEN: Final = GitPullRequestState.OPEN
MERGED: Final = GitPullRequestState.MERGED
CLOSED: Final = GitPullRequestState.CLOSED


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[GitWorld]:
    created = GitWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


# ---------------------------------------------------------------------------
# Builders and probes
# ---------------------------------------------------------------------------


def _pr(
    number: int,
    state: GitPullRequestState = OPEN,
    *,
    repository: str = REPO,
    **changes: Any,
) -> PullRequestRow:
    """A pull request of the observation; a closing time exactly when it is
    not `open`, unless `changes` replaces a field."""
    base = PullRequestRow(
        pull_request_type=GitPullRequestType.PACKAGE,
        repository=repository,
        number=number,
        state=state,
        upstream_created_at=PR_CREATED_UTC,
        upstream_closed_at=None if state is OPEN else PR_CLOSED_UTC,
    )
    return replace(base, **changes)


def _obs(*pull_requests: PullRequestRow, fix_count: int = 0) -> GitTrackObservation:
    return GitTrackObservation(fix_count=fix_count, pull_requests=pull_requests)


async def _track(
    db: AsyncSession,
    *,
    ticket_status: TicketStatus = TicketStatus.ANALYSIS,
    with_cve: bool = True,
    stored: tuple[tuple[int, GitPullRequestState], ...] = (),
    **kwargs: Any,
) -> GitTrack:
    """One track below its own Ticket, with the `stored` rows
    `(number, state)` of `REPO`."""
    seed = GitSeed(db)
    track = await seed.track(
        await seed.ticket(ticket_status, with_cve=with_cve), **kwargs
    )
    for number, state in stored:
        await seed.row(track, number, state=state)
    return track


@dataclass(frozen=True, slots=True)
class Footprint:
    status: str
    delivery_status: str
    fix_evidence_count: int | None
    rows: list[Row]
    events: list[EventRow]


async def _rows(db: AsyncSession, track_id: uuid.UUID) -> list[Row]:
    found = (
        await db.execute(
            select(
                GitTrackPullRequest.pull_request_type,
                GitTrackPullRequest.repository,
                GitTrackPullRequest.number,
                GitTrackPullRequest.state,
                GitTrackPullRequest.upstream_created_at,
                GitTrackPullRequest.upstream_closed_at,
            )
            .where(GitTrackPullRequest.ticket_package_track_id == track_id)
            .order_by(GitTrackPullRequest.repository, GitTrackPullRequest.number)
        )
    ).all()
    return [Row(*values) for values in found]


async def _footprint(db: AsyncSession, track: GitTrack) -> Footprint:
    """The track's affectedness, delivery, `fix_evidence_count`, pull
    request rows, and its Ticket's audit events, as `db` sees them."""
    status, delivery, evidence = (
        await db.execute(
            select(
                TicketPackageTrack.status,
                TicketPackageTrack.delivery_status,
                TicketPackageTrack.fix_evidence_count,
            ).where(TicketPackageTrack.id == track.id)
        )
    ).one()
    return Footprint(
        status,
        delivery,
        evidence,
        await _rows(db, track.id),
        await ticket_events_by_id(db, track.ticket_id),
    )


def _state(
    status: PackageStatus,
    delivery: DeliveryStatus,
    evidence: int | None,
    rows: list[Row],
    events: list[EventRow] | None = None,
) -> Footprint:
    return Footprint(status.value, delivery.value, evidence, rows, events or [])


def _assert_clean(db: AsyncSession) -> None:
    """Nothing is pending in the session: no write was prepared."""
    assert list(db.new) == []
    assert list(db.dirty) == []
    assert list(db.deleted) == []


async def _rejects(
    db: AsyncSession,
    track: GitTrack,
    observation: GitTrackObservation,
    match: str,
    *,
    track_id: uuid.UUID | None = None,
) -> None:
    """`ValueError` matching `match`, and nothing of `track` written."""
    before = await _footprint(db, track)

    with pytest.raises(ValueError, match=match):
        await apply_git_track_observation(
            db,
            track_id=track.id if track_id is None else track_id,
            observation=observation,
        )

    _assert_clean(db)
    assert await _footprint(db, track) == before


def _record_delivery_requests(monkeypatch: pytest.MonkeyPatch) -> list[DeliveryStatus]:
    """Record every delivery requested through the package service."""
    requested: list[DeliveryStatus] = []
    original = package_service.set_track_delivery_status

    async def recording(db: AsyncSession, **kwargs: Any) -> Any:
        requested.append(kwargs["delivery_status"])
        return await original(db, **kwargs)

    monkeypatch.setattr(package_service, "set_track_delivery_status", recording)
    return requested


# ---------------------------------------------------------------------------
# ValueError before any write (Testing Requirement 15)
# ---------------------------------------------------------------------------


class TestValidation:
    """Every rejection: the stored open row 1 and its track are unchanged,
    and the valid new pull request beside the invalid one is not inserted."""

    async def test_negative_fix_count_raises_without_write(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))

        await _rejects(
            db_session,
            track,
            _obs(_pr(1), _pr(2), fix_count=-1),
            "fix count is negative",
        )

    @pytest.mark.parametrize(
        ("changes", "match"),
        [
            pytest.param(
                {"pull_request_type": cast(Any, "package")},
                "invalid type",
                id="type-not-enum",
            ),
            pytest.param({"state": cast(Any, "open")}, "invalid state", id="state"),
            pytest.param({"repository": ""}, "invalid repository", id="empty-repo"),
            pytest.param(
                {"repository": f"{POOL}/" + "x" * (256 - len(POOL) - 1)},
                "invalid repository",
                id="repo-256",
            ),
            pytest.param(
                {"repository": f"{POOL}/fictional\x00package"},
                "invalid repository",
                id="repo-nul",
            ),
            pytest.param(
                {"repository": f"{POOL}/fictional\ud800package"},
                "invalid repository",
                id="repo-surrogate",
            ),
            pytest.param({"number": 0}, "invalid number", id="number-0"),
            pytest.param({"number": -1}, "invalid number", id="number-negative"),
            pytest.param(
                {"number": 2_147_483_648}, "invalid number", id="number-overflow"
            ),
            pytest.param({"number": True}, "invalid number", id="number-bool"),
            pytest.param(
                {"upstream_created_at": datetime(2026, 12, 2, 9, 0)},  # noqa: DTZ001
                "naive",
                id="naive-created",
            ),
            pytest.param(
                {"upstream_closed_at": PR_CLOSED_UTC},
                "closing time exactly when",
                id="open-with-closing-time",
            ),
        ],
    )
    async def test_open_row_violating_a_constraint_raises_without_write(
        self, db_session: AsyncSession, changes: dict[str, Any], match: str
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))

        await _rejects(
            db_session, track, _obs(_pr(1), _pr(2), replace(_pr(3), **changes)), match
        )

    @pytest.mark.parametrize("state", [MERGED, CLOSED])
    @pytest.mark.parametrize(
        ("changes", "match"),
        [
            pytest.param(
                {"upstream_closed_at": datetime(2026, 12, 3, 11, 30)},  # noqa: DTZ001
                "naive",
                id="naive-closed",
            ),
            pytest.param(
                {"upstream_closed_at": None},
                "closing time exactly when",
                id="without-closing-time",
            ),
        ],
    )
    async def test_finished_row_violating_a_constraint_raises_without_write(
        self,
        db_session: AsyncSession,
        state: GitPullRequestState,
        changes: dict[str, Any],
        match: str,
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))

        await _rejects(
            db_session, track, _obs(_pr(1), _pr(2), _pr(3, state, **changes)), match
        )

    async def test_two_rows_differing_only_in_letter_case_raises_without_write(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))

        await _rejects(
            db_session,
            track,
            _obs(_pr(1), _pr(2), _pr(2, repository=REPO.upper())),
            "same repository and number",
        )

    async def test_missing_track_raises_without_write(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))

        await _rejects(
            db_session,
            track,
            _obs(_pr(1), _pr(2)),
            "does not exist",
            track_id=uuid.uuid7(),
        )

    async def test_ibs_track_raises_without_write(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, workflow=WorkflowType.IBS)

        await _rejects(db_session, track, _obs(_pr(2)), "not a Git track")

    @pytest.mark.parametrize(
        "status",
        [TicketStatus.RESOLVED, TicketStatus.IGNORED, TicketStatus.DUPLICATED],
    )
    async def test_inactive_ticket_raises_without_write(
        self, db_session: AsyncSession, status: TicketStatus
    ) -> None:
        track = await _track(db_session, ticket_status=status, stored=((1, OPEN),))

        await _rejects(db_session, track, _obs(_pr(1), _pr(2)), "not active")

    async def test_ticket_without_a_cve_raises_without_write(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, with_cve=False, stored=((1, OPEN),))

        await _rejects(db_session, track, _obs(_pr(1), _pr(2)), "has no CVE")

    @pytest.mark.parametrize("state", [MERGED, CLOSED])
    async def test_observation_lacking_a_stored_finished_row_raises_without_write(
        self, db_session: AsyncSession, state: GitPullRequestState
    ) -> None:
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN), (5, state)),
        )

        await _rejects(
            db_session,
            track,
            _obs(_pr(1), _pr(2)),
            "lacks a stored merged or closed row",
        )


class TestBoundaries:
    """The largest admissible values of the row constraints are stored."""

    async def test_repository_of_255_characters_and_largest_number(
        self, db_session: AsyncSession
    ) -> None:
        repository = f"{POOL}/" + "x" * (255 - len(POOL) - 1)
        assert len(repository) == 255
        track = await _track(db_session)

        result = await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(_pr(2_147_483_647, repository=repository)),
        )

        assert result == "created"
        assert await _rows(db_session, track.id) == [
            row(2_147_483_647, repository=repository)
        ]

    async def test_times_in_another_offset_are_accepted(
        self, db_session: AsyncSession
    ) -> None:
        offset = timezone(timedelta(hours=1))
        track = await _track(db_session)
        created = PR_CREATED_UTC.astimezone(offset)
        closed = PR_CLOSED_UTC.astimezone(offset)

        await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(
                _pr(
                    2,
                    MERGED,
                    upstream_created_at=created,
                    upstream_closed_at=closed,
                )
            ),
        )

        assert await _rows(db_session, track.id) == [row(2, state=MERGED)]


# ---------------------------------------------------------------------------
# Results and idempotency (Testing Requirement 15)
# ---------------------------------------------------------------------------


class TestResults:
    async def test_inserting_a_row_is_created(self, db_session: AsyncSession) -> None:
        track = await _track(db_session)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(2))
        )

        assert result == "created"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS, None, [row(2)]
        )

    async def test_changing_a_row_state_is_updated(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN),),
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(1, MERGED))
        )

        assert result == "updated"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.IN_PROGRESS,
            None,
            [row(1, state=MERGED)],
        )

    async def test_deleting_a_stored_open_row_absent_from_the_set_is_updated(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN), (2, OPEN)),
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(1))
        )

        assert result == "updated"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS, None, [row(1)]
        )

    async def test_a_delivery_change_only_is_updated(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, stored=((1, MERGED),))

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(1, MERGED))
        )

        assert result == "updated"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.IN_PROGRESS,
            None,
            [row(1, state=MERGED)],
        )

    async def test_a_status_change_only_is_updated(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, delivery_status=DeliveryStatus.RELEASED)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=1)
        )

        assert result == "updated"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.FIXED,
            DeliveryStatus.RELEASED,
            1,
            [],
            [track.fixed_event()],
        )

    async def test_nothing_changed_is_a_no_op(self, db_session: AsyncSession) -> None:
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN), (2, CLOSED)),
        )
        before = await _footprint(db_session, track)

        result = await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(_pr(1), _pr(2, CLOSED)),
        )

        assert result == "no_op"
        _assert_clean(db_session)
        assert await _footprint(db_session, track) == before

    async def test_only_the_fix_evidence_count_changing_is_a_no_op(
        self, db_session: AsyncSession
    ) -> None:
        """A track that an administrator set to `FIXED`: the detector
        observes its fix count, without a status change or an event."""
        track = await _track(
            db_session,
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=1)
        )

        assert result == "no_op"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 1, []
        )

    async def test_the_same_observation_applied_again_is_a_no_op(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(db_session, stored=((1, OPEN),))
        observation = _obs(_pr(1, MERGED), _pr(2), fix_count=1)
        first = await apply_git_track_observation(
            db_session, track_id=track.id, observation=observation
        )
        after_first = await _footprint(db_session, track)

        second = await apply_git_track_observation(
            db_session, track_id=track.id, observation=observation
        )

        assert (first, second) == ("created", "no_op")
        _assert_clean(db_session)
        assert await _footprint(db_session, track) == after_first
        assert after_first == _state(
            PackageStatus.FIXED,
            DeliveryStatus.RELEASED,
            1,
            [row(1, state=MERGED), row(2)],
            [track.fixed_event()],
        )


# ---------------------------------------------------------------------------
# Derivation through the package service
# ---------------------------------------------------------------------------


class TestDelivery:
    @pytest.mark.parametrize("state", [OPEN, MERGED])
    async def test_pending_to_in_progress_with_an_open_or_merged_row(
        self,
        db_session: AsyncSession,
        monkeypatch: pytest.MonkeyPatch,
        state: GitPullRequestState,
    ) -> None:
        requested = _record_delivery_requests(monkeypatch)
        track = await _track(db_session)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(2, state))
        )

        assert result == "created"
        assert requested == [DeliveryStatus.IN_PROGRESS]
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.IN_PROGRESS,
            None,
            [row(2, state=state)],
        )

    async def test_a_closed_row_alone_keeps_pending(
        self, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        requested = _record_delivery_requests(monkeypatch)
        track = await _track(db_session)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(2, CLOSED))
        )

        assert result == "created"
        assert requested == []
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.PENDING,
            None,
            [row(2, state=CLOSED)],
        )

    @pytest.mark.parametrize("fix_count", [1, 2])
    async def test_pending_to_released_applies_both_forward_transitions(
        self,
        db_session: AsyncSession,
        monkeypatch: pytest.MonkeyPatch,
        fix_count: int,
    ) -> None:
        requested = _record_delivery_requests(monkeypatch)
        track = await _track(db_session, status=PackageStatus.NOT_AFFECTED)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=fix_count)
        )

        assert result == "updated"
        assert requested == [DeliveryStatus.IN_PROGRESS, DeliveryStatus.RELEASED]
        assert await _footprint(db_session, track) == _state(
            PackageStatus.NOT_AFFECTED, DeliveryStatus.RELEASED, None, []
        )

    async def test_released_is_kept_when_the_observation_derives_pending(
        self, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        requested = _record_delivery_requests(monkeypatch)
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.RELEASED,
            stored=((1, CLOSED),),
        )
        before = await _footprint(db_session, track)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(1, CLOSED))
        )

        assert result == "no_op"
        assert requested == []
        assert await _footprint(db_session, track) == before

    async def test_in_progress_to_pending_when_the_only_row_becomes_closed(
        self, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        requested = _record_delivery_requests(monkeypatch)
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN),),
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(_pr(1, CLOSED))
        )

        assert result == "updated"
        assert requested == [DeliveryStatus.PENDING]
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.PENDING,
            None,
            [row(1, state=CLOSED)],
        )

    async def test_another_open_row_keeps_in_progress(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(
            db_session,
            delivery_status=DeliveryStatus.IN_PROGRESS,
            stored=((1, OPEN), (2, OPEN)),
        )

        result = await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(_pr(1, CLOSED), _pr(2)),
        )

        assert result == "updated"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.IN_PROGRESS,
            None,
            [row(1, state=CLOSED), row(2)],
        )


class TestAffectedness:
    @pytest.mark.parametrize(
        ("status", "evidence", "fix_count"),
        [
            (PackageStatus.ANALYSIS, None, 1),
            (PackageStatus.AFFECTED, None, 1),
            (PackageStatus.AFFECTED, 1, 2),
            (PackageStatus.ANALYSIS, 2, 5),
        ],
        ids=["analysis", "affected", "higher-count", "much-higher"],
    )
    async def test_fixed_when_the_fix_count_exceeds_the_evidence(
        self,
        db_session: AsyncSession,
        status: PackageStatus,
        evidence: int | None,
        fix_count: int,
    ) -> None:
        """One system `track_status_changed` (`user_id` NULL), and the fix
        count is stored."""
        track = await _track(
            db_session,
            status=status,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=evidence,
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=fix_count)
        )

        assert result == "updated"
        footprint = await _footprint(db_session, track)
        assert footprint == _state(
            PackageStatus.FIXED,
            DeliveryStatus.RELEASED,
            fix_count,
            [],
            [track.fixed_event(status)],
        )
        assert footprint.events[0].user_id is None

    @pytest.mark.parametrize("fix_count", [0, 1, 2], ids=["zero", "lower", "equal"])
    async def test_analyst_correction_is_kept_without_a_higher_count(
        self, db_session: AsyncSession, fix_count: int
    ) -> None:
        track = await _track(
            db_session,
            status=PackageStatus.AFFECTED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=2,
        )
        before = await _footprint(db_session, track)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=fix_count)
        )

        assert result == "no_op"
        assert await _footprint(db_session, track) == before

    @pytest.mark.parametrize(
        "status", [PackageStatus.NOT_AFFECTED, PackageStatus.WONT_FIX]
    )
    async def test_a_final_status_is_a_protected_no_op_without_stored_count(
        self, db_session: AsyncSession, status: PackageStatus
    ) -> None:
        track = await _track(
            db_session, status=status, delivery_status=DeliveryStatus.RELEASED
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=1)
        )

        assert result == "no_op"
        assert await _footprint(db_session, track) == _state(
            status, DeliveryStatus.RELEASED, None, []
        )

    async def test_a_higher_count_on_a_fixed_track_is_stored_without_event(
        self, db_session: AsyncSession
    ) -> None:
        track = await _track(
            db_session,
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
            fix_evidence_count=1,
        )

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=3)
        )

        assert result == "no_op"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 3, []
        )


class TestAudit:
    async def test_rows_and_delivery_create_no_event(
        self, db_session: AsyncSession
    ) -> None:
        """Insert, update, delete, and two delivery changes: no event."""
        track = await _track(db_session, stored=((1, OPEN), (2, OPEN), (3, MERGED)))

        result = await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(_pr(1, CLOSED), _pr(3, MERGED), _pr(4)),
        )

        assert result == "created"
        assert await _footprint(db_session, track) == _state(
            PackageStatus.ANALYSIS,
            DeliveryStatus.IN_PROGRESS,
            None,
            [row(1, state=CLOSED), row(3, state=MERGED), row(4)],
        )

    async def test_resulting_status_change_follows_track_status_changed(
        self, db_session: AsyncSession
    ) -> None:
        """The last non-final track of an `Analyzed` Ticket with an
        assessed CVE and a released in-support Product becomes `FIXED`:
        one system `track_status_changed`, then the system `status_change`
        to `Resolved`, without a post-commit effect."""
        seed = GitSeed(db_session)
        ticket = await seed.ticket(TicketStatus.ANALYZED, assessed=True)
        track = await seed.track(ticket, status=PackageStatus.AFFECTED)
        await seed.occurrence(track, await seed.product(), released_at=RELEASED_AT)

        result = await apply_git_track_observation(
            db_session, track_id=track.id, observation=_obs(fix_count=1)
        )

        assert result == "updated"
        assert await ticket_events_by_id(db_session, ticket.id) == [
            track.fixed_event(PackageStatus.AFFECTED),
            status_event(TicketStatus.ANALYZED.value, TicketStatus.RESOLVED.value),
        ]
        assert (
            await db_session.scalar(select(Ticket.status).where(Ticket.id == ticket.id))
            == TicketStatus.RESOLVED.value
        )
        assert pending_ticket_convergence_effects(db_session) == ()
        assert detach_post_commit_callbacks(db_session) == []


# ---------------------------------------------------------------------------
# No network request, no post-commit effect
# ---------------------------------------------------------------------------


class TestNoIO:
    async def test_performs_no_request_publication_or_post_commit_effect(
        self,
        db_session: AsyncSession,
        no_outbound: OutboundGuard,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Every source read of the detector fails when called; the
        outbound guard blocks every HTTP request and connection."""
        called: list[str] = []

        def failing(name: str) -> Callable[..., Any]:
            def fail(*args: Any, **kwargs: Any) -> Any:
                called.append(name)
                raise AssertionError(f"{name} must not be called")

            return fail

        for name in (
            "SuseGitClient",
            "RequestSpacer",
            "fetch_codestream_location",
            "locate_package",
            "read_changelog",
        ):
            monkeypatch.setattr(git_track_release, name, failing(name))
        publications = record_publications(monkeypatch)
        track = await _track(db_session, stored=((1, OPEN),))

        result = await apply_git_track_observation(
            db_session,
            track_id=track.id,
            observation=_obs(_pr(1, MERGED), _pr(2), fix_count=1),
        )

        assert result == "created"
        assert called == []
        assert no_outbound.attempts == []
        assert publications.calls == []
        assert pending_ticket_convergence_effects(db_session) == ()
        assert detach_post_commit_callbacks(db_session) == []


# ---------------------------------------------------------------------------
# Transactions and lock serialization (independent sessions)
# ---------------------------------------------------------------------------


async def _committed_track(world: GitWorld, **kwargs: Any) -> GitTrack:
    seed = GitSeed(world.session, world)
    track = await seed.track(await seed.ticket(), **kwargs)
    await seed.row(track, 1)
    await seed.commit()
    return track


_FULL: Final = _obs(_pr(1, MERGED), _pr(2), fix_count=1)
"""An observation that inserts, updates, changes delivery and status, stores
the fix count, and creates an event."""


class TestTransaction:
    async def test_flushes_without_commit_and_rolls_back_with_the_caller(
        self, world: GitWorld
    ) -> None:
        track = await _committed_track(world)
        probe = await world.probe()
        committed = await _footprint(probe, track)
        await probe.rollback()
        session = await world.open_session()

        result = await apply_git_track_observation(
            session, track_id=track.id, observation=_FULL
        )

        assert result == "created"
        assert session.in_transaction()
        _assert_clean(session)
        assert await _footprint(session, track) == _state(
            PackageStatus.FIXED,
            DeliveryStatus.RELEASED,
            1,
            [row(1, state=MERGED), row(2)],
            [track.fixed_event()],
        )
        assert pending_ticket_convergence_effects(session) == ()
        assert detach_post_commit_callbacks(session) == []
        # Nothing is committed while the caller's transaction is open.
        assert await _footprint(probe, track) == committed
        await probe.rollback()

        await session.rollback()

        assert await _footprint(session, track) == committed
        await session.rollback()
        assert await _footprint(probe, track) == committed
        await probe.rollback()

    async def test_everything_commits_with_the_caller(self, world: GitWorld) -> None:
        track = await _committed_track(world)
        session = await world.open_session()

        await apply_git_track_observation(session, track_id=track.id, observation=_FULL)
        await session.commit()

        assert await rows_of(world, track) == [row(1, state=MERGED), row(2)]
        state = await track_state(world, track)
        assert (state.status, state.delivery_status, state.fix_evidence_count) == (
            PackageStatus.FIXED.value,
            DeliveryStatus.RELEASED.value,
            1,
        )
        assert await events_of(world, track.ticket_id) == [track.fixed_event()]


class TestLockSerialization:
    async def test_waits_for_the_ticket_lock_of_another_transaction(
        self, world: GitWorld
    ) -> None:
        track = await _committed_track(world)
        holder = await world.open_session()
        waiter = await world.open_session()
        await holder.execute(
            select(Ticket.id).where(Ticket.id == track.ticket_id).with_for_update()
        )

        task = world.start(
            waiter,
            apply_git_track_observation(waiter, track_id=track.id, observation=_FULL),
        )
        await assert_lock_wait(task, waiter=waiter, blocked_by=holder)
        assert await rows_of(world, track) == [row(1)]
        await holder.commit()

        assert await asyncio.wait_for(task, timeout=WAIT) == "created"
        await waiter.commit()
        assert await rows_of(world, track) == [row(1, state=MERGED), row(2)]
        assert await events_of(world, track.ticket_id) == [track.fixed_event()]

    async def test_revalidates_the_rows_committed_while_it_waited(
        self, world: GitWorld
    ) -> None:
        """The holder stores a merged row under the Ticket lock; the waiter,
        which read the track before the lock, rejects its observation that
        lacks that row and writes nothing."""
        track = await _committed_track(world)
        holder = await world.open_session()
        waiter = await world.open_session()
        await holder.execute(
            select(Ticket.id).where(Ticket.id == track.ticket_id).with_for_update()
        )

        task = world.start(
            waiter,
            apply_git_track_observation(waiter, track_id=track.id, observation=_FULL),
        )
        await assert_lock_wait(task, waiter=waiter, blocked_by=holder)
        await GitSeed(holder).row(track, 9, state=MERGED)
        await holder.commit()

        with pytest.raises(ValueError, match="lacks a stored merged or closed row"):
            await asyncio.wait_for(task, timeout=WAIT)
        _assert_clean(waiter)
        await waiter.rollback()
        assert await rows_of(world, track) == [row(1), row(9, state=MERGED)]
        assert await events_of(world, track.ticket_id) == []
