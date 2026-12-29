"""Service integration tests for the package-add IBS request catch-up of
`package_service.add_package_to_ticket()` step 9
(backend/app/services/package_service.py).

Owning specifications:

- docs/features/packages/package-service.md (`add_package_to_ticket()`
  steps 9-10, Idempotency, Error handling (Step 9); Architectural Test
  Requirement "Package-add request catch-up").
- docs/features/packages/package-model.md (Adding Packages to a Ticket,
  step 4).
- docs/features/packages/ibs-submission-tracking.md (Accelerators >
  Package Addition; Structured Logs: `ibs_request_catch_up_dispatch_failed`).
- docs/conventions.md (Caller-Owned Service Transactions; Transaction
  Hygiene Rules: a post-commit effect runs only after the owner's commit).
- docs/features/platform/testing-strategy.md (Service Functions; Audit
  Trail Testing: the publication path creates no event).

The orchestrator never commits, so each test acts as the caller-owned
transaction owner on `db_session`: it calls `add_package_to_ticket()`,
commits (a savepoint release rolled back at teardown), takes the
registered callbacks with `app.database.detach_post_commit_callbacks()`,
and awaits them, as the post-ingest and Product catalog backfill owners do.
The owners themselves (`get_db()`, post-ingest resolution, Product catalog
backfill, Ticket convergence) are tested in their own modules.

SMELT is the in-process `PackageSmelt` fake; `task_publication.publish_task`
is substituted by a recorder that can raise. Unless a test states
otherwise, a Ticket is CVE-less with `severity_manual = High` and the
call is a system invocation with the `CVE package resolution` comment.
Expected values are transcribed from the specifications
(`tests.support.package_addition.request_catch_up()`), never computed
with the module under test.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import pytest
from celery.exceptions import OperationalError as BrokerOperationalError
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.config import settings
from app.core.enums import TicketStatus, WorkflowType
from app.core.exceptions import TicketNotMutableError
from app.database import detach_post_commit_callbacks
from app.models.product import Product
from app.models.system_setting import SystemSetting
from app.models.ticket_audit_event import TicketAuditEvent
from app.services import package_service, task_publication
from app.services.package_service import (
    AddPackageResult,
    PackageAlreadyExcludedError,
    PackageRecordsOutcome,
)
from app.services.packages.detect_git_track_releases import DetectGitTrackReleases
from app.services.packages.sync_ibs_requests import SyncIbsRequests
from tests.support.cvss_chain import DEFAULT_VERSION
from tests.support.package_addition import (
    GIT_TRACK_CATCH_UP_FAILED,
    REQUEST_CATCH_UP_FAILED,
    PackageSmelt,
    add,
    by_fetcher,
    codestream,
    git_track_catch_up,
    git_track_catch_up_failed,
    publish,
    request_catch_up,
    request_catch_up_failed,
)
from tests.support.package_records import (
    NEW_TRACK,
    SKIPPED,
    Tree,
    catalog_product,
    new_occurrence,
    package_added_event,
    package_tree,
    seed_occurrence,
    seed_package,
    seed_track,
    seed_user,
)
from tests.support.smelt import SMELT_TEST_API_URL
from tests.support.ticket_mutations import (
    EVAL,
    TicketFactory,
    VAUser,
    cveless,
    ticket_events_by_id,
)

pytest_plugins = ["tests.support.ticket_mutation_fixtures"]
"""Provides the shared `va_user` fixture."""

Logs = list[MutableMapping[str, Any]]

PKG = "fictional-libexample"
IBS_REF = "Fictional:Product:15-SP7:Update"
IBS_REF_2 = "Fictional:Product:16.0:Update"
GIT_REF = "fictional/slfo-1.1"
GIT_REF_2 = "fictional/slfo-1.2"

MARKER = "fictional-private-marker-5c1e"
"""A private string carried by an injected publication error; it must never
reach a log."""

BROKER_URL = f"amqp://sentinel-user:{MARKER}@broker.example.test:5672//"
"""A fictional credential-bearing broker URL carried by the injected error."""

QUEUE = "fictional-catch-up-queue"
"""A fictional queue name for the `SyncIbsRequests.queue` and
`DetectGitTrackReleases.queue` substitutions."""


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The service's UTC date is the controlled `EVAL`."""
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def _smelt_api_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both SMELT clients build their URLs from the fictional test origin."""
    monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)


@pytest.fixture(autouse=True)
async def _default_setting(
    system_setting_factory: Callable[..., Awaitable[SystemSetting]],
) -> SystemSetting:
    """The persisted `default_cvss_version` (the test schema has none)."""
    return await system_setting_factory(
        key="default_cvss_version", value=DEFAULT_VERSION
    )


@dataclass
class _Publish:
    """Substitute for `task_publication.publish_task` recording each call
    and then raising `error`, when set."""

    error: BaseException | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)

    async def __call__(self, task_name: str, **options: Any) -> None:
        self.calls.append({"task_name": task_name, **options})
        if self.error is not None:
            raise self.error


@pytest.fixture(autouse=True)
def published(monkeypatch: pytest.MonkeyPatch) -> _Publish:
    recorder = _Publish()
    monkeypatch.setattr(task_publication, "publish_task", recorder)
    return recorder


async def _current(db: AsyncSession, count: int = 1) -> list[Product]:
    """`count` catalog Products published in the current snapshot."""
    products = [await catalog_product(db) for _ in range(count)]
    await publish(db, *products)
    return products


async def _audit_event_count(db: AsyncSession) -> int:
    count = (
        await db.execute(select(func.count()).select_from(TicketAuditEvent))
    ).scalar_one()
    return int(count)


def _catch_up_logs(logs: Logs) -> Logs:
    return [
        entry
        for entry in logs
        if entry["event"]
        in {
            REQUEST_CATCH_UP_FAILED,
            GIT_TRACK_CATCH_UP_FAILED,
            "post_commit_callback_failed",
        }
    ]


async def _committed_callbacks(
    db: AsyncSession, published: _Publish, count: int
) -> list[Callable[[], Awaitable[None]]]:
    """Act as the transaction owner: no publication happened before the
    commit; commit; detach exactly `count` registered callbacks, still
    without a publication."""
    assert published.calls == []
    await db.commit()
    callbacks = detach_post_commit_callbacks(db)
    assert len(callbacks) == count
    assert published.calls == []
    return callbacks


async def _committed_callback(
    db: AsyncSession, published: _Publish
) -> Callable[[], Awaitable[None]]:
    """`_committed_callbacks()` for exactly one registered callback."""
    (callback,) = await _committed_callbacks(db, published, 1)
    return callback


Workflow = Literal["ibs", "git"]

_WORKFLOWS = [pytest.param("ibs", id="ibs"), pytest.param("git", id="git")]

_ENTRY: Final[frozendict[Workflow, tuple[str, str, WorkflowType]]] = frozendict(
    {
        "ibs": (IBS_REF, "IBS", WorkflowType.IBS),
        "git": (GIT_REF, "SLFO", WorkflowType.GIT),
    }
)
"""The reference, SMELT maintenance process, and persisted workflow of the
one new track of each workflow."""


def _expected_publication(workflow: Workflow, ticket_id: uuid.UUID) -> dict[str, Any]:
    if workflow == "ibs":
        return request_catch_up(ticket_id)
    return git_track_catch_up(ticket_id)


def _expected_failure(
    workflow: Workflow, ticket_id: uuid.UUID, cause: str
) -> dict[str, Any]:
    if workflow == "ibs":
        return request_catch_up_failed(ticket_id, cause)
    return git_track_catch_up_failed(ticket_id, cause)


async def _addition(
    db: AsyncSession, ticket_factory: TicketFactory, workflow: Workflow
) -> tuple[uuid.UUID, Product, AddPackageResult]:
    """Add `PKG` with one new track of `workflow` holding one current
    Product."""
    ticket = await cveless(ticket_factory)
    (product,) = await _current(db)
    reference, process, _ = _ENTRY[workflow]
    smelt = PackageSmelt.ok(codestream(reference, process, product.cpe))
    result = await add(db, ticket.id, PKG, smelt)
    return ticket.id, product, result


# ---------------------------------------------------------------------------
# Registration and post-commit publication (step 9)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestRegistration:
    @pytest.mark.parametrize(
        ("ibs_tracks", "git_tracks"),
        [
            pytest.param(1, 1, id="one-ibs-one-git"),
            pytest.param(2, 1, id="two-ibs-one-git"),
            pytest.param(1, 2, id="one-ibs-two-git"),
        ],
    )
    async def test_new_ibs_and_git_tracks_register_one_callback_per_workflow(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        published: _Publish,
        ibs_tracks: int,
        git_tracks: int,
    ) -> None:
        """A user-facing addition creates `ibs_tracks` IBS tracks and
        `git_tracks` Git tracks. Nothing is published by the call or the
        commit; exactly two callbacks are registered, each of which, run
        after the commit, publishes exactly one generic `run_catch_up` with
        the default queue: together one for `sync_ibs_requests` and one for
        `detect_git_track_releases`, both for the Ticket, and nothing else.
        The publications create no audit event: only the delegated
        `package_added` exists."""
        actor = await va_user()
        ticket = await cveless(ticket_factory, assignee_id=actor.id)
        products = await _current(db_session, ibs_tracks + git_tracks)
        refs = [
            *[(ref, "IBS") for ref in [IBS_REF, IBS_REF_2][:ibs_tracks]],
            *[(ref, "SLFO") for ref in [GIT_REF, GIT_REF_2][:git_tracks]],
        ]
        smelt = PackageSmelt.ok(
            *[
                codestream(ref, process, product.cpe)
                for (ref, process), product in zip(refs, products, strict=True)
            ]
        )

        result = await add(db_session, ticket.id, PKG, smelt, actor=actor)

        assert result.outcome is PackageRecordsOutcome.PACKAGE_TREE_CHANGED
        assert sorted(t.workflow_type for t in result.created_tracks) == sorted(
            [WorkflowType.IBS] * ibs_tracks + [WorkflowType.GIT] * git_tracks
        )
        callbacks = await _committed_callbacks(db_session, published, 2)
        events_before = await _audit_event_count(db_session)

        with capture_logs() as logs:
            for index, callback in enumerate(callbacks, start=1):
                await callback()
                assert len(published.calls) == index

        assert by_fetcher(published.calls) == [
            git_track_catch_up(ticket.id),
            request_catch_up(ticket.id),
        ]
        assert await _audit_event_count(db_session) == events_before
        assert await ticket_events_by_id(db_session, ticket.id) == [
            package_added_event(PKG, actor)
        ]
        assert _catch_up_logs(logs) == []

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    @pytest.mark.parametrize(
        "tracks", [pytest.param(1, id="one-track"), pytest.param(2, id="two-tracks")]
    )
    async def test_new_tracks_of_one_workflow_register_one_callback(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        published: _Publish,
        workflow: Workflow,
        tracks: int,
    ) -> None:
        """A user-facing addition that creates `tracks` new tracks of only
        one workflow registers exactly one callback; run after the commit,
        it publishes exactly one `run_catch_up` for that workflow's fetcher
        (`sync_ibs_requests` or `detect_git_track_releases`) and the Ticket
        with the default queue (`None`), and none for the other workflow.
        The publication creates no audit event."""
        actor = await va_user()
        ticket = await cveless(ticket_factory, assignee_id=actor.id)
        products = await _current(db_session, tracks)
        references = {"ibs": [IBS_REF, IBS_REF_2], "git": [GIT_REF, GIT_REF_2]}
        _, process, workflow_type = _ENTRY[workflow]
        smelt = PackageSmelt.ok(
            *[
                codestream(ref, process, product.cpe)
                for ref, product in zip(
                    references[workflow][:tracks], products, strict=True
                )
            ]
        )

        result = await add(db_session, ticket.id, PKG, smelt, actor=actor)

        assert result.outcome is PackageRecordsOutcome.PACKAGE_TREE_CHANGED
        assert [t.workflow_type for t in result.created_tracks] == [
            workflow_type
        ] * tracks
        callback = await _committed_callback(db_session, published)
        events_before = await _audit_event_count(db_session)

        with capture_logs() as logs:
            await callback()

        assert published.calls == [_expected_publication(workflow, ticket.id)]
        assert await _audit_event_count(db_session) == events_before
        assert _catch_up_logs(logs) == []

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    async def test_queue_comes_from_the_registered_fetcher_class(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        monkeypatch: pytest.MonkeyPatch,
        workflow: Workflow,
    ) -> None:
        """The publication carries the `queue` of the workflow's fetcher
        class (`SyncIbsRequests` or `DetectGitTrackReleases`), here a
        fictional queue name instead of the default `None`."""
        fetcher = SyncIbsRequests if workflow == "ibs" else DetectGitTrackReleases
        monkeypatch.setattr(fetcher, "queue", QUEUE)
        ticket_id, _product, _result = await _addition(
            db_session, ticket_factory, workflow
        )
        callback = await _committed_callback(db_session, published)

        await callback()

        expected = _expected_publication(workflow, ticket_id)
        assert published.calls == [{**expected, "queue": QUEUE}]

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    @pytest.mark.parametrize(
        "case", ["product-only", "maintainer-only", "no-op", "inactive"]
    )
    async def test_outcome_without_a_new_track_registers_nothing(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        case: str,
        workflow: Workflow,
    ) -> None:
        """For each workflow, a Product added below an existing track of
        that workflow, a maintainer-only mutation, a complete no-op repeat,
        and the `active_ticket_only` skip of a `Resolved` Ticket register no
        callback and publish nothing, even after the commit."""
        reference, process, workflow_type = _ENTRY[workflow]
        inactive = case == "inactive"
        status = TicketStatus.RESOLVED if inactive else TicketStatus.ANALYSIS
        ticket = await cveless(ticket_factory, status=status)
        p1, p2 = await _current(db_session, 2)
        if case in {"product-only", "maintainer-only", "no-op"}:
            package = await seed_package(db_session, ticket.id, PKG)
            track = await seed_track(
                db_session, package, reference, workflow=workflow_type
            )
            await seed_occurrence(db_session, track, p1)
        emails: list[str] = []
        if case == "maintainer-only":
            await seed_user(db_session, email="maint.catchup@example.com")
            emails.append("maint.catchup@example.com")
        cpes = (p1.cpe, p2.cpe) if case == "product-only" else (p1.cpe,)
        smelt = PackageSmelt.ok(codestream(reference, process, *cpes), emails=emails)

        result = await add(
            db_session, ticket.id, PKG, smelt, active_ticket_only=inactive
        )

        expected_outcome = {
            "product-only": PackageRecordsOutcome.PACKAGE_TREE_CHANGED,
            "maintainer-only": PackageRecordsOutcome.MAINTAINER_ONLY,
            "no-op": PackageRecordsOutcome.PACKAGE_TREE_NO_OP,
            "inactive": PackageRecordsOutcome.ACTIVE_TICKET_ONLY_SKIPPED,
        }[case]
        assert result.outcome is expected_outcome
        assert result.created_tracks == ()
        if inactive:
            assert result == SKIPPED
        await db_session.commit()
        assert detach_post_commit_callbacks(db_session) == []
        assert published.calls == []

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    @pytest.mark.parametrize("case", ["already-excluded", "not-mutable"])
    async def test_raising_call_registers_nothing(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        published: _Publish,
        case: str,
        workflow: Workflow,
    ) -> None:
        """A public addition that would create a new track of `workflow`
        raises `PackageAlreadyExcludedError` (a directly excluded package)
        or `TicketNotMutableError` (an `Ignored` Ticket) under the lock: no
        callback is registered and nothing is published."""
        actor = await va_user()
        not_mutable = case == "not-mutable"
        status = TicketStatus.IGNORED if not_mutable else TicketStatus.ANALYSIS
        ticket = await cveless(ticket_factory, status=status)
        (product,) = await _current(db_session)
        if case == "already-excluded":
            await seed_package(db_session, ticket.id, PKG, excluded=True)
        reference, process, _ = _ENTRY[workflow]
        smelt = PackageSmelt.ok(codestream(reference, process, product.cpe))
        error = TicketNotMutableError if not_mutable else PackageAlreadyExcludedError

        with pytest.raises(error):
            await add(db_session, ticket.id, PKG, smelt, actor=actor)

        assert detach_post_commit_callbacks(db_session) == []
        assert published.calls == []

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    async def test_nothing_is_published_before_commit_or_after_a_rollback(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        workflow: Workflow,
    ) -> None:
        """The call registers its callback but publishes nothing itself; a
        caller that rolls back instead of committing publishes nothing and
        leaves no package tree."""
        ticket_id, _product, result = await _addition(
            db_session, ticket_factory, workflow
        )

        assert result.outcome is PackageRecordsOutcome.PACKAGE_TREE_CHANGED
        assert published.calls == []

        await db_session.rollback()

        assert published.calls == []
        assert await package_tree(db_session, ticket_id, PKG) is None


# ---------------------------------------------------------------------------
# Best-effort publication (Error handling (Step 9); Structured Logs)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestBestEffortPublication:
    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    @pytest.mark.parametrize(
        "make_error",
        [
            pytest.param(
                lambda: BrokerOperationalError(f"{BROKER_URL} connection refused"),
                id="broker-operational",
            ),
            pytest.param(lambda: RuntimeError(MARKER), id="runtime"),
        ],
    )
    async def test_publication_failure_is_logged_once_and_absorbed(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        make_error: Callable[[], Exception],
        workflow: Workflow,
    ) -> None:
        """The callback returns normally (no exception) after exactly one
        WARNING of its workflow (`ibs_request_catch_up_dispatch_failed` or
        `git_track_release_catch_up_dispatch_failed`) carrying only the
        Ticket UUID, the fetcher name, and the exception class (no
        `exc_info`, no exception text); the committed rows and events are
        unchanged and nothing is retried."""
        ticket_id, product, _result = await _addition(
            db_session, ticket_factory, workflow
        )
        callback = await _committed_callback(db_session, published)
        error = make_error()
        published.error = error
        events_before = await ticket_events_by_id(db_session, ticket_id)

        with capture_logs() as logs:
            await callback()

        reference, _, workflow_type = _ENTRY[workflow]
        assert published.calls == [_expected_publication(workflow, ticket_id)]
        assert _catch_up_logs(logs) == [
            _expected_failure(workflow, ticket_id, type(error).__name__)
        ]
        assert MARKER not in repr(logs)
        assert "broker.example.test" not in repr(logs)
        assert await package_tree(db_session, ticket_id, PKG) == Tree(
            None,
            {reference: NEW_TRACK[workflow_type]},
            {(reference, product.id): new_occurrence(True)},
        )
        assert await ticket_events_by_id(db_session, ticket_id) == events_before

    async def test_failed_git_track_publication_leaves_the_request_publication(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A package with new tracks of both workflows: the Git track release
        catch-up publication fails and is logged once and absorbed, while
        the request catch-up callback still publishes normally; neither
        raises."""
        ticket = await cveless(ticket_factory)
        p1, p2 = await _current(db_session, 2)
        smelt = PackageSmelt.ok(
            codestream(IBS_REF, "IBS", p1.cpe), codestream(GIT_REF, "SLFO", p2.cpe)
        )
        await add(db_session, ticket.id, PKG, smelt)
        callbacks = await _committed_callbacks(db_session, published, 2)
        error = RuntimeError(MARKER)

        async def _publish(task_name: str, **options: Any) -> None:
            published.calls.append({"task_name": task_name, **options})
            if options["kwargs"]["fetcher_name"] == DetectGitTrackReleases.name:
                raise error

        monkeypatch.setattr(task_publication, "publish_task", _publish)

        with capture_logs() as logs:
            for callback in callbacks:
                await callback()

        assert by_fetcher(published.calls) == [
            git_track_catch_up(ticket.id),
            request_catch_up(ticket.id),
        ]
        assert _catch_up_logs(logs) == [
            git_track_catch_up_failed(ticket.id, "RuntimeError")
        ]
        assert MARKER not in repr(logs)

    @pytest.mark.parametrize("workflow", _WORKFLOWS)
    @pytest.mark.parametrize(
        "make_signal",
        [
            pytest.param(SoftTimeLimitExceeded, id="soft-time-limit"),
            pytest.param(MemoryError, id="memory-error"),
            pytest.param(asyncio.CancelledError, id="cancelled"),
        ],
    )
    async def test_control_signal_propagates_unchanged_without_the_warning(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        published: _Publish,
        make_signal: Callable[[], BaseException],
        workflow: Workflow,
    ) -> None:
        """`SoftTimeLimitExceeded`, `MemoryError`, and cancellation raised by
        the publication escape the callback as the same object and are not
        logged as a failed catch-up publication."""
        ticket_id, _product, _result = await _addition(
            db_session, ticket_factory, workflow
        )
        callback = await _committed_callback(db_session, published)
        signal = make_signal()
        published.error = signal

        with capture_logs() as logs, pytest.raises(type(signal)) as raised:
            await callback()

        assert raised.value is signal
        assert published.calls == [_expected_publication(workflow, ticket_id)]
        assert _catch_up_logs(logs) == []
