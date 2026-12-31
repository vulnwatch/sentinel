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
  the package as a source entry), the fix time, the builds of a track
  advisory (its source entries, and those of every other sibling advisory
  with its issued time, with the version and release of its entry of the
  package: the package and its flavors), the qualifying builds, the
  examination order, and Decision steps 1-3, including the context
  advisory and its tiebreak, and the partial-data rule: a match from
  complete examinations is evidence even when another examination failed,
  and without a match the first failed examination in the examination
  order fails the occurrence;
- Shipped Changelog Evidence (`evaluate_shipped_changelog()`): Changelog
  Builds (the `SUSE:Products:` changelog repositories, the shipped files
  that belong to the package or, when none does, to a flavor name, the
  names other than the package's of the builds of every track advisory)
  and Changelog Decision steps 1-4: the first changelog repository with a
  changelog build decides; its builds' headers are read in code-point
  order of file name; the first complete changelog without the CVE is a
  definitive negative; every header complete and naming the CVE records
  the evidence; otherwise the first failed header fails the occurrence.

The functions perform only the examinations that the decision needs, in
the specified order: the shipped build evaluation requests a `primary`
only when a fix time exists, and the traversals stop at the first match.
Versions and releases are compared only by exact equality, never parsed
or ordered; file names are compared whole and case-sensitively.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

from app.services.packages.git_product_repositories import (
    ExaminationFailure,
    ExaminedDataType,
    HeaderExamination,
    PrimaryExamination,
    UpdateinfoExamination,
)
from app.services.packages.ibs_repodata import RepositoryFailureCategory
from app.services.packages.ibs_updateinfo import UpdateinfoSnapshot, ValidatedAdvisory


class Examinations(Protocol):
    """The per-invocation examinations (`GitProductExaminations`)."""

    async def updateinfo(
        self, repository: str, *, requester: uuid.UUID
    ) -> UpdateinfoExamination: ...

    async def primary(
        self, repository: str, *, requester: uuid.UUID
    ) -> PrimaryExamination: ...

    async def package_header(
        self, repository: str, file_name: str, *, requester: uuid.UUID
    ) -> HeaderExamination: ...


CHANGELOG_REPOSITORY_PREFIX: Final = "SUSE:Products:"
"""Only these Product repositories can decide the shipped changelog
evidence (Changelog Builds)."""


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
class ShippedChangelogEvidence:
    """`shipped_changelog` evidence: the deciding repository, its audit
    context."""

    repository: str


@dataclass(frozen=True, slots=True)
class NoEvidence:
    """Every examination that the decision required completed without
    establishing the release."""


@dataclass(frozen=True, slots=True)
class EvidenceFailure:
    """The decision is incomplete: `repository` is the failed examination
    of `data_type` that decides the reason category."""

    repository: str
    data_type: ExaminedDataType
    reason_category: RepositoryFailureCategory
    http_status: int | None = None


AdvisoryOutcome = AdvisoryEvidence | NoEvidence | EvidenceFailure
ShippedBuildOutcome = ShippedBuildEvidence | NoEvidence | EvidenceFailure
ShippedChangelogOutcome = ShippedChangelogEvidence | NoEvidence | EvidenceFailure


@dataclass(frozen=True, slots=True)
class SiblingProduct:
    """One sibling Product of a track: its CPE and its Product
    repositories in tier order."""

    cpe: str
    repositories: tuple[str, ...]


def _failure(
    repository: str, data_type: ExaminedDataType, failure: ExaminationFailure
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
    track, snapshots, failures = await _track_advisories(
        examinations,
        occurrence_id=occurrence_id,
        siblings=siblings,
        package_name=package_name,
    )

    fix_times = [
        advisory.issued
        for advisory in track
        if advisory.is_security and cve_id in advisory.cve_ids
    ]
    if not fix_times:
        # Step 1: no track advisory names the CVE.
        return failures[0] if failures else NoEvidence()
    fix_time = min(fix_times)

    qualifying = _qualifying_builds(
        track, snapshots.values(), fix_time=fix_time, package_name=package_name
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


async def evaluate_shipped_changelog(
    examinations: Examinations,
    *,
    occurrence_id: uuid.UUID,
    siblings: Sequence[SiblingProduct],
    repositories: Sequence[str],
    cve_id: str,
    package_name: str,
) -> ShippedChangelogOutcome:
    """The shipped changelog evidence of one occurrence whose shipped build
    evidence completed without evidence (Shipped Changelog Evidence).

    `siblings` and `repositories` as for `evaluate_shipped_build()`. The
    flavor names come from the sibling `updateinfo` examinations, which
    the shipped build evaluation completed before this one.
    """
    track, snapshots, _failures = await _track_advisories(
        examinations,
        occurrence_id=occurrence_id,
        siblings=siblings,
        package_name=package_name,
    )
    flavors = _flavor_names(track, snapshots.values(), package_name=package_name)

    # Step 1: the deciding repository.
    deciding: tuple[str, tuple[str, ...]] | None = None
    for repository in repositories:
        if not repository.startswith(CHANGELOG_REPOSITORY_PREFIX):
            continue
        primary = await examinations.primary(repository, requester=occurrence_id)
        if isinstance(primary, ExaminationFailure):
            return _failure(repository, "primary", primary)
        builds = primary.by_name.get(package_name, ())
        if not builds:
            builds = tuple(
                sorted(
                    name
                    for flavor in flavors
                    for name in primary.by_name.get(flavor, ())
                )
            )
        if builds:
            deciding = (repository, builds)
            break
    if deciding is None:
        return NoEvidence()

    # Steps 2-4.
    repository, builds = deciding
    first_failure: EvidenceFailure | None = None
    for file_name in builds:
        header = await examinations.package_header(
            repository, file_name, requester=occurrence_id
        )
        if isinstance(header, ExaminationFailure):
            if first_failure is None:
                first_failure = _failure(repository, "package_header", header)
            continue
        if cve_id not in header.cve_ids:
            return NoEvidence()
    if first_failure is not None:
        return first_failure
    return ShippedChangelogEvidence(repository=repository)


async def _track_advisories(
    examinations: Examinations,
    *,
    occurrence_id: uuid.UUID,
    siblings: Sequence[SiblingProduct],
    package_name: str,
) -> tuple[
    list[ValidatedAdvisory], dict[str, UpdateinfoSnapshot], list[EvidenceFailure]
]:
    """The track advisories (one entry per repository that holds one), the
    complete sibling snapshots by repository, and the failed sibling
    examinations in examination order."""
    failures: list[EvidenceFailure] = []
    track: list[ValidatedAdvisory] = []
    snapshots: dict[str, UpdateinfoSnapshot] = {}
    for sibling in siblings:
        for repository in sibling.repositories:
            result = await examinations.updateinfo(repository, requester=occurrence_id)
            if isinstance(result, ExaminationFailure):
                failures.append(_failure(repository, "updateinfo", result))
                continue
            if repository not in snapshots:
                snapshots[repository] = result.snapshot
                track.extend(result.snapshot.advisories_of(package_name))
    return track, snapshots, failures


def _flavor_names(
    track: Iterable[ValidatedAdvisory],
    snapshots: Iterable[UpdateinfoSnapshot],
    *,
    package_name: str,
) -> frozenset[str]:
    """The names other than `package_name` of the builds of every track
    advisory, whatever its type and issued time (Changelog Builds)."""
    snapshots = tuple(snapshots)
    releases: dict[int, set[tuple[str, str]]] = {}
    for advisory in track:
        releases.setdefault(advisory.issued, set()).update(
            (entry.version, entry.release)
            for entry in advisory.source_entries
            if entry.name == package_name
        )
    names: set[str] = set()
    for issued, wanted in releases.items():
        for snapshot in snapshots:
            for builds in snapshot.builds_at(issued):
                names.update(
                    entry.name
                    for entry in builds.source_entries
                    if (entry.version, entry.release) in wanted
                )
    names.discard(package_name)
    return frozenset(names)


def _qualifying_builds(
    track: Iterable[ValidatedAdvisory],
    snapshots: Iterable[UpdateinfoSnapshot],
    *,
    fix_time: int,
    package_name: str,
) -> dict[str, set[tuple[int, str]]]:
    """File name -> (issued, advisory ID) of each sibling advisory whose
    source entry with that file name is a build of a track advisory issued
    no earlier than the fix time (Track Advisories).

    The builds of a track advisory `A` are the source entries of `A` and
    of every other sibling advisory with `A`'s issued time whose version
    and release equal those of an entry of `A` named `package_name`.
    """
    snapshots = tuple(snapshots)
    # Issued time -> the (version, release) pairs of the package's entries
    # of the track advisories with that time.
    releases: dict[int, set[tuple[str, str]]] = {}
    for advisory in track:
        if advisory.issued < fix_time:
            continue
        releases.setdefault(advisory.issued, set()).update(
            (entry.version, entry.release)
            for entry in advisory.source_entries
            if entry.name == package_name
        )
    qualifying: dict[str, set[tuple[int, str]]] = {}
    for issued, wanted in releases.items():
        for snapshot in snapshots:
            for builds in snapshot.builds_at(issued):
                for entry in builds.source_entries:
                    if (entry.version, entry.release) in wanted:
                        qualifying.setdefault(entry.file_name, set()).add(
                            (builds.issued, builds.advisory_id)
                        )
    return qualifying
