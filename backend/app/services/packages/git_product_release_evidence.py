"""The evidence decisions of the Git Product release detector.

Implements docs/features/packages/git-product-release-detection.md over the
examinations of one invocation (`git_product_repositories`), without any
database, Redis, or filesystem access:

- Advisory Evidence (`evaluate_advisory()`): Advisory Validation and the
  Advisory Traversal of one occurrence: its Product repositories in tier
  order; a failed examination fails the occurrence; the first repository
  with a matching stable security advisory decides it, with the earliest
  issued time and, for a tie, the lexically smallest advisory ID;
- Shipped Build Evidence (`evaluate_shipped_build()`): Track Advisories
  (the stable advisories of any `type` of the sibling Products that name
  the package as a source entry), the fix time, the qualifying builds, the
  examination order, and Decision steps 1-3, including the context
  advisory and its tiebreak, and the partial-data rule: a match from
  complete examinations is evidence even when another examination failed,
  and without a match the first failed examination in the examination
  order fails the occurrence.

The functions perform only the examinations that the decision needs, in
the specified order: a `primary` is requested only when a fix time exists,
and the traversals stop at the first match. Versions and releases are
never parsed; file names are compared whole and case-sensitively.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from app.services.packages.git_product_repositories import (
    ExaminationFailure,
    PrimaryExamination,
    UpdateinfoExamination,
)
from app.services.packages.ibs_repodata import DataType, RepositoryFailureCategory
from app.services.packages.ibs_updateinfo import ValidatedAdvisory


class Examinations(Protocol):
    """The per-invocation examinations (`GitProductExaminations`)."""

    async def updateinfo(
        self, repository: str, *, requester: uuid.UUID
    ) -> UpdateinfoExamination: ...

    async def primary(
        self, repository: str, *, requester: uuid.UUID
    ) -> PrimaryExamination: ...


@dataclass(frozen=True, slots=True)
class AdvisoryEvidence:
    """`advisory` evidence: the matching repository, the selected issued
    time, and its advisory ID."""

    repository: str
    issued_at: datetime
    advisory_id: str


@dataclass(frozen=True, slots=True)
class ShippedBuildEvidence:
    """`shipped_build` evidence: the `primary` that ships a qualifying
    build, and the context advisory that published it."""

    repository: str
    advisory_id: str


@dataclass(frozen=True, slots=True)
class NoEvidence:
    """Every examination that the decision required completed without
    establishing the release."""


@dataclass(frozen=True, slots=True)
class EvidenceFailure:
    """The decision is incomplete: `repository` is the failed examination
    of `data_type` that decides the reason category."""

    repository: str
    data_type: DataType
    reason_category: RepositoryFailureCategory
    http_status: int | None = None


AdvisoryOutcome = AdvisoryEvidence | NoEvidence | EvidenceFailure
ShippedBuildOutcome = ShippedBuildEvidence | NoEvidence | EvidenceFailure


@dataclass(frozen=True, slots=True)
class SiblingProduct:
    """One sibling Product of a track: its CPE and its Product
    repositories in tier order."""

    cpe: str
    repositories: tuple[str, ...]


def _failure(
    repository: str, data_type: DataType, failure: ExaminationFailure
) -> EvidenceFailure:
    return EvidenceFailure(
        repository=repository,
        data_type=data_type,
        reason_category=failure.category,
        http_status=failure.http_status,
    )


async def evaluate_advisory(
    examinations: Examinations,
    *,
    occurrence_id: uuid.UUID,
    repositories: Sequence[str],
    cve_id: str,
    package_name: str,
) -> AdvisoryOutcome:
    """The advisory evidence of one occurrence (Advisory Traversal).

    `repositories` are the occurrence's Product repositories in tier
    order. Returns the first repository's match, `NoEvidence` when every
    repository completed without one (also for no repository), or the
    failure of the first failed repository, after which no later
    repository is examined.
    """
    for repository in repositories:
        result = await examinations.updateinfo(repository, requester=occurrence_id)
        if isinstance(result, ExaminationFailure):
            return _failure(repository, "updateinfo", result)
        matches = result.snapshot.matches(cve_id, package_name)
        if matches:
            first = matches[0]
            return AdvisoryEvidence(
                repository=repository,
                issued_at=first.issued_at,
                advisory_id=first.advisory_id,
            )
    return NoEvidence()


async def evaluate_shipped_build(
    examinations: Examinations,
    *,
    occurrence_id: uuid.UUID,
    siblings: Sequence[SiblingProduct],
    repositories: Sequence[str],
    cve_id: str,
    package_name: str,
) -> ShippedBuildOutcome:
    """The shipped build evidence of one occurrence whose advisory
    evidence completed without a match (Shipped Build Evidence, Decision).

    `siblings` are the sibling Products of the occurrence's track, its own
    Product included, in ascending code-point order of CPE; `repositories`
    are the occurrence's own Product repositories in tier order.
    """
    failures: list[EvidenceFailure] = []
    # Every track advisory, one entry per repository that holds it.
    track: list[ValidatedAdvisory] = []
    for sibling in siblings:
        for repository in sibling.repositories:
            result = await examinations.updateinfo(repository, requester=occurrence_id)
            if isinstance(result, ExaminationFailure):
                failures.append(_failure(repository, "updateinfo", result))
                continue
            track.extend(result.snapshot.advisories_of(package_name))

    fix_times = [
        advisory.issued
        for advisory in track
        if advisory.is_security and cve_id in advisory.cve_ids
    ]
    if not fix_times:
        # Step 1: no track advisory names the CVE.
        return failures[0] if failures else NoEvidence()
    fix_time = min(fix_times)

    # File name -> (issued, advisory ID) of each track advisory, issued no
    # earlier than the fix time, that names it.
    qualifying: dict[str, list[tuple[int, str]]] = {}
    for advisory in track:
        if advisory.issued < fix_time:
            continue
        for name in advisory.source_rpms[package_name]:
            qualifying.setdefault(name, []).append(
                (advisory.issued, advisory.advisory_id)
            )

    # Step 2: the first complete `primary` that ships a qualifying build.
    for repository in repositories:
        primary = await examinations.primary(repository, requester=occurrence_id)
        if isinstance(primary, ExaminationFailure):
            failures.append(_failure(repository, "primary", primary))
            continue
        shipped = primary.shipped & qualifying.keys()
        if shipped:
            _issued, context = min(
                publisher for name in shipped for publisher in qualifying[name]
            )
            return ShippedBuildEvidence(repository=repository, advisory_id=context)

    # Step 3.
    return failures[0] if failures else NoEvidence()
