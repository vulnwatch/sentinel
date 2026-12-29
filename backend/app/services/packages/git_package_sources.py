"""Package location and changelog entries in a Git codestream.

Implements docs/features/packages/git-track-release-detection.md (Sources
of a Track: Package Location and Changelog Entries):

- The root entry named exactly the package decides where its sources are:
  a submodule names the package repository and commit, a directory is the
  package directory in the codestream repository at the codestream commit.
- A submodule address is resolved as Git resolves it, against the address
  of the codestream repository, and must again name exactly an owner and a
  repository on `src.suse.de`; a `.git` suffix is removed.
- The changelog of a package state is every `.changes` file of its
  directory, each distinct content read once. A line of at least 60
  hyphens separates two entries; equal entries count once; an entry names
  a CVE when it contains the canonical ID, in upper case and not followed
  by another digit.

Changelog text contains names and email addresses: it is kept in memory
only and never appears in a representation, a log, or an error.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final, Literal

from app.services.packages.smelt_codestream_location import CodestreamLocation
from app.services.packages.suse_git_client import (
    SUSE_GIT_ORIGIN,
    DirectoryEntry,
    GitRepository,
    OtherEntry,
    PackageEntry,
    RepositoryFile,
    SubmoduleEntry,
    SuseGitClient,
)

PackageUnobservableReason = Literal[
    "unsupported_repository", "package_absent", "changelog_absent"
]

CHANGELOG_SUFFIX: Final = ".changes"
SEPARATOR_MIN_HYPHENS: Final = 60

_SEPARATOR: Final = re.compile(f"-{{{SEPARATOR_MIN_HYPHENS},}}")
_CVE_ID: Final = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_ABSOLUTE_PREFIX: Final = f"{SUSE_GIT_ORIGIN}/"
_PRINTABLE_ASCII: Final = re.compile(r"[\x21-\x7e]+")
_GIT_SUFFIX: Final = ".git"


@dataclass(frozen=True, slots=True)
class PackageLocation:
    """Where the sources of a package are.

    `directory` is `None` for the root of a package repository (a
    submodule) and the package directory otherwise; `files` is the listing
    of that directory when it was already read.
    """

    repository: GitRepository
    commit: str
    directory: str | None
    files: tuple[RepositoryFile, ...] | None = None


@dataclass(frozen=True, slots=True)
class PackageUnobservable:
    """The codestream holds no observable sources of the package."""

    reason: PackageUnobservableReason


@dataclass(frozen=True, slots=True)
class Changelog:
    """The distinct changelog entries of one package state."""

    entries: frozenset[str] = field(repr=False)

    def __repr__(self) -> str:
        return f"Changelog(<{len(self.entries)} entries>)"

    def entry_count(self, cve_id: str) -> int:
        """The number of entries that name `cve_id`.

        Raises `ValueError` when `cve_id` is not a canonical CVE ID.
        """
        if _CVE_ID.fullmatch(cve_id) is None:
            msg = "not a canonical CVE ID"
            raise ValueError(msg)
        pattern = re.compile(re.escape(cve_id) + r"(?![0-9])")
        return sum(1 for entry in self.entries if pattern.search(entry))

    def entry_counts(self) -> dict[str, int]:
        """The entry count of every CVE ID that an entry names, in one pass.

        Equal to `entry_count(cve_id)` for each canonical ID: the pattern
        takes every digit of the sequence number, so an ID is never found
        inside a longer one, and an ID that no entry names is absent. It
        lets a caller keep only the counts instead of the entries.
        """
        counts: dict[str, int] = {}
        for entry in self.entries:
            for cve_id in set(_CVE_ID.findall(entry)):
                counts[cve_id] = counts.get(cve_id, 0) + 1
        return counts


def resolve_submodule_url(codestream: GitRepository, url: str) -> GitRepository | None:
    """The repository that a submodule address names, or `None`.

    A relative address (`./` or `../`) is resolved against
    `https://src.suse.de/{codestream}`: each `..` removes one segment, and
    it cannot climb above the origin. An absolute address must start with
    `https://src.suse.de/`, without port, user information, query, or
    fragment. The result must have exactly an owner and a repository; one
    `.git` suffix is removed. Any other form is `None`.
    """
    if _PRINTABLE_ASCII.fullmatch(url) is None or "?" in url or "#" in url:
        return None
    if url.startswith(("./", "../")):
        segments = [codestream.owner, codestream.name]
        remainder = url.split("/")
        while remainder and remainder[0] in (".", ".."):
            if remainder.pop(0) == "..":
                if not segments:
                    return None
                segments.pop()
        segments += remainder
    elif url.startswith(_ABSOLUTE_PREFIX):
        segments = url[len(_ABSOLUTE_PREFIX) :].split("/")
    else:
        return None
    if len(segments) != 2:
        return None
    owner, name = segments
    try:
        return GitRepository(owner, name.removesuffix(_GIT_SUFFIX))
    except ValueError:
        return None


def locate_package(
    codestream: GitRepository,
    *,
    commit: str,
    package_name: str,
    entry: PackageEntry | None,
) -> PackageLocation | PackageUnobservable:
    """The location of `package_name` from its root entry at `commit`.

    `entry` is the result of `SuseGitClient.get_package_entry()`.
    """
    match entry:
        case None:
            return PackageUnobservable(reason="package_absent")
        case SubmoduleEntry(commit=submodule_commit, url=url):
            repository = resolve_submodule_url(codestream, url)
            if repository is None:
                return PackageUnobservable(reason="unsupported_repository")
            return PackageLocation(
                repository=repository, commit=submodule_commit, directory=None
            )
        case DirectoryEntry(files=files):
            return PackageLocation(
                repository=codestream,
                commit=commit,
                directory=package_name,
                files=files,
            )
        case OtherEntry():
            return PackageUnobservable(reason="unsupported_repository")


async def find_package(
    client: SuseGitClient,
    codestream: CodestreamLocation,
    *,
    commit: str,
    package_name: str,
) -> PackageLocation | PackageUnobservable:
    """Read the root entry of `package_name` at the codestream `commit`
    and return its location. Failures of the read propagate."""
    entry = await client.get_package_entry(
        codestream.repository, package_name, commit=commit
    )
    return locate_package(
        codestream.repository, commit=commit, package_name=package_name, entry=entry
    )


def changelog_files(files: Iterable[RepositoryFile]) -> tuple[RepositoryFile, ...]:
    """The `.changes` files of a listing, one for each distinct content."""
    selected: list[RepositoryFile] = []
    contents: set[str] = set()
    for item in files:
        if (
            item.type == "file"
            and item.name.endswith(CHANGELOG_SUFFIX)
            and item.sha not in contents
        ):
            contents.add(item.sha)
            selected.append(item)
    return tuple(selected)


def parse_entries(contents: Iterable[bytes]) -> frozenset[str]:
    """The distinct entries of the changelog files `contents`.

    Text that is not valid UTF-8 is decoded with replacement characters.
    An entry is the text between two separator lines, or between one and
    the start or end of a file, without surrounding whitespace; an empty
    one is not an entry.
    """
    entries: set[str] = set()
    for content in contents:
        current: list[str] = []
        for line in content.decode("utf-8", errors="replace").split("\n"):
            if _SEPARATOR.fullmatch(line.rstrip()) is not None:
                _add_entry(entries, current)
                current = []
            else:
                current.append(line)
        _add_entry(entries, current)
    return frozenset(entries)


def _add_entry(entries: set[str], lines: list[str]) -> None:
    entry = "\n".join(lines).strip()
    if entry:
        entries.add(entry)


async def read_changelog(
    client: SuseGitClient,
    repository: GitRepository,
    *,
    commit: str,
    directory: str | None,
    files: tuple[RepositoryFile, ...] | None = None,
) -> Changelog | None:
    """The changelog of the package state, or `None` when the package
    directory has no `.changes` file.

    `files` is the listing of the directory when it was already read;
    otherwise it is read. Failures of the reads propagate, including
    `SuseGitNotFoundError` for a commit that is no longer served.
    """
    if files is None:
        files = await client.list_files(repository, commit=commit, directory=directory)
    selected = changelog_files(files)
    if not selected:
        return None
    contents = [
        await client.read_file(repository, item.path, commit=commit)
        for item in selected
    ]
    return Changelog(entries=parse_entries(contents))


async def read_package_changelog(
    client: SuseGitClient, location: PackageLocation
) -> Changelog | None:
    """The changelog at the location of a package."""
    return await read_changelog(
        client,
        location.repository,
        commit=location.commit,
        directory=location.directory,
        files=location.files,
    )
