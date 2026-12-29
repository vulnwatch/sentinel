"""`detect_git_track_releases`: Git track release detection fetcher.

Implements docs/features/packages/git-track-release-detection.md (Fetcher:
detect_git_track_releases; Triggers). Both `execute()` and `catch_up()`
select their tracks read-only with `select_git_track_ids()`, end that read
transaction, and delegate to `reconcile_git_track_releases()`, which owns
the SMELT and `src.suse.de` reads, the independent per-track transactions,
and the Ticket lock. Neither method takes a lock.

- A run raises `FetcherError("SUSE_GIT_TOKEN not configured")` before its
  first database read when the token is empty; a catch-up checks the
  token only after it has found a track in scope.
- HTTP 401 ends a run with `FetcherError("SUSE Git rejected the access
  token")`; in a catch-up the current and every remaining track fail.
- The request delay is the run's `request_delay`, and the class
  `default_request_delay` in a catch-up, which has no run snapshot.
- Metrics: `created`, `updated`, and `no_op` are succeeded; `created` is
  also created and `updated` also updated; `failed` is failed.
- `catch_up()` returns silently when nothing is selected, returns normally
  on partial success, and raises the non-retryable
  `FetcherError("All {failed} Git track release checks failed")` when
  every selected track failed.

Requests use `BaseFetcher.http_client`, the shared HTTP client, which the
fetcher lifecycle and `run_catch_up` close.
"""

from __future__ import annotations

import uuid
from typing import Final

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.base_fetcher import BaseFetcher, FetcherError
from app.services.packages.git_track_release import (
    GitTrackReleaseOutcome,
    GitTrackSelectionError,
    reconcile_git_track_releases,
    select_git_track_ids,
)
from app.services.packages.suse_git_client import SuseGitUnauthorizedError

TOKEN_NOT_CONFIGURED_MESSAGE: Final = "SUSE_GIT_TOKEN not configured"  # noqa: S105 — error message, not a credential
UNAUTHORIZED_MESSAGE: Final = "SUSE Git rejected the access token"
ENUMERATION_FAILED_MESSAGE: Final = "Failed to enumerate Git track release candidates"


def all_failed_message(failed: int) -> str:
    """The sanitized public message of an all-failed catch-up."""
    return f"All {failed} Git track release checks failed"


def _token() -> str:
    """The configured `SUSE_GIT_TOKEN`; raises the token guard when empty."""
    token = settings.suse_git_token.get_secret_value()
    if not token:
        raise FetcherError(TOKEN_NOT_CONFIGURED_MESSAGE)
    return token


class DetectGitTrackReleases(BaseFetcher):
    """Reconcile pull requests, delivery, and fixes of Git tracks."""

    name = "detect_git_track_releases"
    description = (
        "Reconcile pull requests, delivery, and fixes of the Git tracks of "
        "active Tickets"
    )
    default_schedule = "30 3 * * *"
    default_request_delay = 0
    participates_in_catch_up = True

    async def execute(self, session: AsyncSession) -> None:
        token = _token()
        try:
            track_ids = await select_git_track_ids(session)
            await session.commit()
        except SQLAlchemyError as exc:
            raise FetcherError(ENUMERATION_FAILED_MESSAGE) from exc
        try:
            await reconcile_git_track_releases(
                track_ids,
                http_client=self.http_client,
                token=token,
                fetcher_name=self.name,
                request_delay=self._run_request_delay(),
                on_outcome=self._record_outcome,
            )
        except GitTrackSelectionError as exc:
            raise FetcherError(ENUMERATION_FAILED_MESSAGE) from exc
        except SuseGitUnauthorizedError as exc:
            raise FetcherError(UNAUTHORIZED_MESSAGE) from exc

    def _run_request_delay(self) -> float:
        """The run snapshot's `request_delay`; the class value only when
        `execute()` is called outside `run()`."""
        if self.config is not None:
            return self.config.request_delay
        return self.default_request_delay

    def _record_outcome(self, outcome: GitTrackReleaseOutcome) -> None:
        if outcome.kind == "failed":
            self.record_failed()
            return
        self.record_succeeded()
        if outcome.kind == "created":
            self.record_created()
        elif outcome.kind == "updated":
            self.record_updated()

    async def catch_up(self, ticket_id: str, session: AsyncSession) -> None:
        """Reconcile the Git tracks of one Ticket.

        git-track-release-detection.md (Triggers). The passed session only
        reads; every mutation runs in its own session inside the
        reconciliation. Returns silently when the Ticket does not exist or
        no track is in scope. Reports no metric.
        """
        ticket = uuid.UUID(ticket_id)
        try:
            track_ids = await select_git_track_ids(session, ticket_id=ticket)
            await session.commit()
        except SQLAlchemyError as exc:
            raise FetcherError(ENUMERATION_FAILED_MESSAGE) from exc
        if not track_ids:
            return
        token = _token()
        try:
            outcomes = await reconcile_git_track_releases(
                track_ids,
                http_client=self.http_client,
                token=token,
                fetcher_name=self.name,
                request_delay=self.default_request_delay,
                unauthorized="fail_remaining",
                ticket_id=ticket,
            )
        except GitTrackSelectionError as exc:
            raise FetcherError(ENUMERATION_FAILED_MESSAGE) from exc
        failed = sum(1 for outcome in outcomes if outcome.kind == "failed")
        if outcomes and failed == len(outcomes):
            raise FetcherError(all_failed_message(failed))
