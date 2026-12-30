"""Read-only client of the Gitea API of `src.suse.de`.

Implements the `src.suse.de` operations of
docs/features/packages/git-track-release-detection.md (External Contract):
the branch commit, the package entry, the package files, a changelog file,
the pull request lists, one pull request, and the codestream pull request
search. Every request is a `GET` below the constant origin
`https://src.suse.de/api/v1`, authenticated with
`Authorization: token {SUSE_GIT_TOKEN}`. Request URLs are built only from
that constant and from validated values (`GitRepository`, commit IDs,
percent-encoded segments), never from an address received from SMELT or a
submodule, so the token reaches no other host (Security and Privacy).

Requests go through the caller's shared HTTP client
(docs/features/platform/networking.md): its transport, retries, timeouts,
and `User-Agent` apply; each request is built on its own, so no default
header or cookie of the client is merged into it, and redirects are never
followed. The optional `waiter` is awaited before every request (the
fetcher's Request Delay).

Outcomes the specification treats differently are distinguishable:

- an absent package (HTTP 404 of the package entry) and a pull request that
  no longer exists (HTTP 404 or a redirect when read by number) are `None`;
- HTTP 401 raises `SuseGitUnauthorizedError`;
- any other HTTP 404 raises `SuseGitNotFoundError`, so that a caller can
  recognize a head commit or merge base that is no longer served;
- every other failure raises `SuseGitError` with a bounded category:
  `transport`, `http_status`, or `invalid_response`.

No error carries a URL, a response body, or the token. Pull request titles
and bodies, authors, and changelog text are never returned or stored: the
search returns only the numbers of the matching pull requests, and a
changelog file is returned as bytes for the caller to parse in memory.

The client performs network I/O only: it opens no database session and
acquires no lock.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Hashable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal, Protocol
from urllib.parse import quote

import httpx
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
)

from app.core.external_strings import AdmissibleStr
from app.services.http_client import ACCEPT_ENCODING, INFRA_FAILURE_TYPES
from app.services.json_decoding import decode_json

SUSE_GIT_HOST: Final = "src.suse.de"
SUSE_GIT_ORIGIN: Final = f"https://{SUSE_GIT_HOST}"
API_URL: Final = f"{SUSE_GIT_ORIGIN}/api/v1"

PAGE_LIMIT: Final = 50
"""Items per page; `src.suse.de` returns at most 50."""

MAX_INTEGER: Final = 2_147_483_647
"""The largest accepted number (`GitTrackPullRequest.number`, INTEGER)."""

REPOSITORY_MAX_LENGTH: Final = 255
"""The `GitTrackPullRequest.repository` column length."""

SuseGitFailureCategory = Literal[
    "transport", "http_status", "unauthorized", "invalid_response"
]
PullRequestListState = Literal["open", "closed"]
PullRequestState = Literal["open", "merged", "closed"]

_JSON: Final = "application/json"
_ANY: Final = "*/*"
_REPOSITORY_NAME: Final = re.compile(r"[A-Za-z0-9_.-]+")
_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_TIMESTAMP: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_PULL_REQUEST_LINE: Final = re.compile(r"PR: ([^\s!]+)!([1-9][0-9]*)")
_REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})


class RequestWaiter(Protocol):
    """The caller's request spacing, awaited before every request."""

    async def wait(self) -> None: ...


class SuseGitError(Exception):
    """A `src.suse.de` request failed or its response was invalid.

    Carries only a bounded `category` and the HTTP status code when a
    response exists; never a URL, a response body, or the token.
    """

    def __init__(
        self, category: SuseGitFailureCategory, *, http_status: int | None = None
    ) -> None:
        super().__init__(category)
        self.category: SuseGitFailureCategory = category
        self.http_status = http_status


class SuseGitUnauthorizedError(SuseGitError):
    """`src.suse.de` rejected the access token (HTTP 401)."""

    def __init__(self) -> None:
        super().__init__("unauthorized", http_status=401)


class SuseGitNotFoundError(SuseGitError):
    """HTTP 404 where the contract gives it no meaning of its own.

    A failure (`http_status`); a caller that compares the head commit and
    the merge base of a pull request recognizes an unserved commit by it.
    """

    def __init__(self) -> None:
        super().__init__("http_status", http_status=404)


def is_object_id(value: str) -> bool:
    """Whether `value` is a SHA-1 or SHA-256 object ID in lowercase hex."""
    return _OBJECT_ID.fullmatch(value) is not None


def _valid_repository_segment(value: str) -> bool:
    return _REPOSITORY_NAME.fullmatch(value) is not None and value not in (".", "..")


@dataclass(frozen=True, slots=True)
class GitRepository:
    """An owner and a repository on `src.suse.de`, as one stored value.

    Both segments consist of ASCII letters, digits, `_`, `.`, and `-`, and
    are neither `.` nor `..`; `full_name` has at most 255 characters.
    Raises `ValueError` otherwise. Letter case is preserved; `same_as()`
    compares without regard to it, as `src.suse.de` does.
    """

    owner: str
    name: str

    def __post_init__(self) -> None:
        if not (
            _valid_repository_segment(self.owner)
            and _valid_repository_segment(self.name)
            and len(self.full_name) <= REPOSITORY_MAX_LENGTH
        ):
            msg = "invalid src.suse.de repository"
            raise ValueError(msg)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    def same_as(self, other: GitRepository) -> bool:
        return self.full_name.casefold() == other.full_name.casefold()

    @classmethod
    def from_full_name(cls, value: str) -> GitRepository:
        """Parse `owner/repository`; raises `ValueError` for any other form."""
        owner, separator, name = value.partition("/")
        if not separator:
            msg = "invalid src.suse.de repository"
            raise ValueError(msg)
        return cls(owner, name)


@dataclass(frozen=True, slots=True)
class RepositoryFile:
    """One entry of a directory listing."""

    type: str
    name: str
    path: str
    sha: str


@dataclass(frozen=True, slots=True)
class SubmoduleEntry:
    """The package entry is a submodule at `commit`."""

    commit: str
    url: str


@dataclass(frozen=True, slots=True)
class DirectoryEntry:
    """The package entry is a directory with these entries."""

    files: tuple[RepositoryFile, ...]


@dataclass(frozen=True, slots=True)
class OtherEntry:
    """The package entry has another type, such as a file or a symlink."""

    entry_type: str


PackageEntry = SubmoduleEntry | DirectoryEntry | OtherEntry


@dataclass(frozen=True, slots=True)
class PullRequest:
    """The consumed fields of one pull request.

    `repository` is the base repository as `src.suse.de` returns it;
    `closed_at` is `None` exactly while `state` is `open`. `merge_base` is
    `None` only for a pull request closed without a merge whose merge base
    `src.suse.de` returns empty; such a pull request is never compared.
    """

    repository: GitRepository
    number: int
    state: PullRequestState
    created_at: datetime
    closed_at: datetime | None
    head_commit: str
    merge_base: str | None
    base_branch: str


# --------------------------------------------------------------------------
# Response models
# --------------------------------------------------------------------------


def _object_id(value: object) -> object:
    if isinstance(value, str) and not is_object_id(value):
        msg = "not a SHA-1 or SHA-256 object ID"
        raise ValueError(msg)
    return value


def _timestamp(value: object) -> object:
    if not isinstance(value, str):
        return value
    if _TIMESTAMP.fullmatch(value) is None:
        msg = "not an RFC 3339 time with an offset"
        raise ValueError(msg)
    return datetime.fromisoformat(value).astimezone(UTC)


ObjectId = Annotated[str, BeforeValidator(_object_id)]
UpstreamTime = Annotated[datetime, BeforeValidator(_timestamp)]
Number = Annotated[int, Field(ge=1, le=MAX_INTEGER)]


class _Model(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", frozen=True)


class _BranchCommit(_Model):
    id: ObjectId


class _Branch(_Model):
    commit: _BranchCommit


class _Submodule(_Model):
    type: Literal["submodule"]
    sha: ObjectId
    submodule_git_url: str = Field(min_length=1)


class _TypedEntry(_Model):
    type: str


class _ListedFile(_Model):
    type: str = Field(min_length=1)
    name: str = Field(min_length=1)
    path: str = Field(min_length=1)
    sha: ObjectId


class _Head(_Model):
    sha: ObjectId


class _BaseRepository(_Model):
    full_name: AdmissibleStr


class _Base(_Model):
    ref: str = Field(min_length=1)
    repo: _BaseRepository


class _PullRequest(_Model):
    number: Number
    state: Literal["open", "closed"]
    merged: bool
    created_at: UpstreamTime
    closed_at: UpstreamTime | None
    merge_base: ObjectId | Literal[""]
    head: _Head
    base: _Base


class _SearchRepository(_Model):
    full_name: AdmissibleStr


class _SearchItem(_Model):
    number: Number
    body: str
    repository: _SearchRepository


_LISTED_FILES: TypeAdapter[list[_ListedFile]] = TypeAdapter(list[_ListedFile])


# --------------------------------------------------------------------------
# URL building
# --------------------------------------------------------------------------


def _segment(value: str) -> str:
    return quote(value, safe="")


def _path(value: str) -> str:
    """Percent-encode a repository path, segment by segment."""
    segments = value.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        msg = "path cannot form URL path segments"
        raise ValueError(msg)
    return "/".join(_segment(segment) for segment in segments)


def _repository_url(repository: GitRepository) -> str:
    return f"{API_URL}/repos/{_segment(repository.owner)}/{_segment(repository.name)}"


def _commit(commit: str) -> str:
    if not is_object_id(commit):
        msg = "commit must be a SHA-1 or SHA-256 object ID"
        raise ValueError(msg)
    return commit


def _branch(value: str) -> str:
    if value in ("", ".", ".."):
        msg = "branch cannot form one URL path segment"
        raise ValueError(msg)
    return value


def _single_segment(value: str, what: str) -> str:
    if value in ("", ".", "..") or "/" in value:
        msg = f"{what} cannot form one URL path segment"
        raise ValueError(msg)
    return value


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------


class SuseGitClient:
    """The `src.suse.de` operations of one invocation.

    `client` is the caller's shared HTTP client; `token` is the non-empty
    value of `SUSE_GIT_TOKEN`, sent only in the requests of this client.
    Every method raises `ValueError` before any request for an argument
    that cannot form its request.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        token: str,
        waiter: RequestWaiter | None = None,
    ) -> None:
        if not token:
            msg = "SUSE_GIT_TOKEN is empty"
            raise ValueError(msg)
        self._client = client
        self._token = token
        self._waiter = waiter

    def __repr__(self) -> str:
        return "SuseGitClient()"

    async def get_branch_commit(self, repository: GitRepository, branch: str) -> str:
        """The commit that `branch` points to. HTTP 404 is a failure."""
        url = f"{_repository_url(repository)}/branches/{_segment(_branch(branch))}"
        body = await self._json(url)
        return _validate(_Branch, body).commit.id

    async def get_package_entry(
        self, repository: GitRepository, package_name: str, *, commit: str
    ) -> PackageEntry | None:
        """The root entry named exactly `package_name` at `commit`.

        `None` when the repository does not contain it (HTTP 404).
        """
        name = _single_segment(package_name, "package_name")
        url = (
            f"{_repository_url(repository)}/contents/{_segment(name)}"
            f"?ref={_segment(_commit(commit))}"
        )
        fetched = await self._fetch(url, accept=_JSON, absent=frozenset({404}))
        if fetched is None:
            return None
        body = _decode(fetched[0])
        if isinstance(body, list):
            return DirectoryEntry(files=_listing(body, directory=name))
        entry_type = _validate(_TypedEntry, body).type
        if entry_type != "submodule":
            return OtherEntry(entry_type=entry_type)
        submodule = _validate(_Submodule, body)
        return SubmoduleEntry(commit=submodule.sha, url=submodule.submodule_git_url)

    async def list_files(
        self, repository: GitRepository, *, commit: str, directory: str | None = None
    ) -> tuple[RepositoryFile, ...]:
        """The entries of `directory` (the root when `None`) at `commit`.

        HTTP 404 raises `SuseGitNotFoundError`.
        """
        suffix = "" if directory is None else f"/{_path(directory)}"
        url = (
            f"{_repository_url(repository)}/contents{suffix}"
            f"?ref={_segment(_commit(commit))}"
        )
        body = await self._json(url)
        if not isinstance(body, list):
            raise SuseGitError("invalid_response")
        return _listing(body, directory=directory)

    async def read_file(
        self, repository: GitRepository, path: str, *, commit: str
    ) -> bytes:
        """The content of the file `path` at `commit`, as served.

        HTTP 404 raises `SuseGitNotFoundError`.
        """
        url = (
            f"{_repository_url(repository)}/raw/{_path(path)}"
            f"?ref={_segment(_commit(commit))}"
        )
        fetched = await self._fetch(url, accept=_ANY)
        assert fetched is not None
        return fetched[0]

    async def list_pull_requests(
        self,
        repository: GitRepository,
        *,
        base_branch: str,
        state: PullRequestListState,
    ) -> tuple[PullRequest, ...]:
        """The pull requests of `repository` with `base_branch`, most
        recently updated first.

        Open pull requests are read page by page until `X-Total-Count` is
        reached; of the closed ones, only the first page is read. A list that
        changes while it is read, so that it ends before its total, its
        total changes, or a pull request appears twice, is a failure.
        """
        _branch(base_branch)

        def page_url(page: int) -> str:
            return (
                f"{_repository_url(repository)}/pulls?state={state}"
                f"&base_branch={_segment(base_branch)}&sort=recentupdate"
                f"&limit={PAGE_LIMIT}&page={page}"
            )

        return await self._list(
            page_url,
            _pull_request,
            key=lambda item: item.number,
            all_pages=state == "open",
        )

    async def get_pull_request(
        self, repository: GitRepository, number: int
    ) -> PullRequest | None:
        """One pull request, or `None` when it no longer exists.

        HTTP 404 and a redirect both mean that it no longer exists: a
        renamed repository redirects.
        """
        if not 1 <= number <= MAX_INTEGER:
            msg = "number is out of range"
            raise ValueError(msg)
        url = f"{_repository_url(repository)}/pulls/{number}"
        fetched = await self._fetch(
            url, accept=_JSON, absent=_REDIRECT_STATUSES | {404}
        )
        if fetched is None:
            return None
        pull_request = _pull_request(_decode(fetched[0]))
        if pull_request.number != number:
            raise SuseGitError("invalid_response")
        return pull_request

    async def search_codestream_pull_requests(
        self,
        codestream: GitRepository,
        *,
        package_repository: GitRepository,
        package_number: int,
    ) -> tuple[int, ...]:
        """The numbers of the pull requests of `codestream` whose body names
        the package pull request on an exact `PR:` line.

        The search runs over the owner of `codestream` and is read page by
        page until `X-Total-Count`, under the list rules of
        `list_pull_requests()`. A candidate of another repository, or
        without the exact line, is left out; repository names are compared
        without regard to letter case. Bodies are never returned.
        """
        if not 1 <= package_number <= MAX_INTEGER:
            msg = "package_number is out of range"
            raise ValueError(msg)
        query = _segment(f"{package_repository.full_name}!{package_number}")

        def page_url(page: int) -> str:
            return (
                f"{API_URL}/repos/issues/search?type=pulls"
                f"&owner={_segment(codestream.owner)}&state=all&q={query}"
                f"&limit={PAGE_LIMIT}&page={page}"
            )

        items = await self._list(
            page_url,
            _search_item,
            key=lambda item: (item[0].full_name.casefold(), item[1]),
            all_pages=True,
        )
        return tuple(
            number
            for repository, number, body in items
            if repository.same_as(codestream)
            and _names_pull_request(body, package_repository, package_number)
        )

    # ----------------------------------------------------------------------

    async def _list[T](
        self,
        page_url: Callable[[int], str],
        parse: Callable[[Any], T],
        *,
        key: Callable[[T], Hashable],
        all_pages: bool,
    ) -> tuple[T, ...]:
        items: list[T] = []
        seen: set[Hashable] = set()
        total: int | None = None
        page = 1
        while True:
            fetched = await self._fetch(page_url(page), accept=_JSON)
            assert fetched is not None
            content, headers = fetched
            page_total = _total_count(headers)
            if total is not None and page_total != total:
                raise SuseGitError("invalid_response")
            total = page_total
            body = _decode(content)
            if not isinstance(body, list) or len(body) > PAGE_LIMIT:
                raise SuseGitError("invalid_response")
            for raw in body:
                item = parse(raw)
                item_key = key(item)
                if item_key in seen:
                    raise SuseGitError("invalid_response")
                seen.add(item_key)
                items.append(item)
            if len(items) > total:
                raise SuseGitError("invalid_response")
            if not all_pages or len(items) == total:
                return tuple(items)
            if not body:
                raise SuseGitError("invalid_response")
            page += 1

    async def _json(self, url: str) -> Any:
        fetched = await self._fetch(url, accept=_JSON)
        assert fetched is not None
        return _decode(fetched[0])

    async def _fetch(
        self, url: str, *, accept: str, absent: frozenset[int] = frozenset()
    ) -> tuple[bytes, httpx.Headers] | None:
        """The body and headers of an HTTP 200 response.

        `None` for a status in `absent`. HTTP 401 raises
        `SuseGitUnauthorizedError`, another HTTP 404
        `SuseGitNotFoundError`, and every other status `SuseGitError`
        without reading the body.
        """
        response = await self._send(url, accept=accept)
        try:
            status = response.status_code
            if status == 200:
                try:
                    content = await response.aread()
                except INFRA_FAILURE_TYPES:
                    raise SuseGitError("transport", http_status=status) from None
                except httpx.DecodingError:
                    raise SuseGitError("invalid_response", http_status=status) from None
                return content, response.headers
            if status == 401:
                raise SuseGitUnauthorizedError
            if status in absent:
                return None
            if status == 404:
                raise SuseGitNotFoundError
            raise SuseGitError("http_status", http_status=status)
        finally:
            await response.aclose()

    async def _send(self, url: str, *, accept: str) -> httpx.Response:
        # Every URL is built from the constant origin; the check guards
        # against a future caller that would pass another one.
        if not url.startswith(f"{API_URL}/"):
            msg = "request outside the src.suse.de API"
            raise ValueError(msg)
        if self._waiter is not None:
            await self._waiter.wait()
        # Built directly rather than through `build_request()`, which would
        # merge the client's default headers, query parameters, and cookies.
        headers = {
            "Accept": accept,
            "Accept-Encoding": ACCEPT_ENCODING,
            "Authorization": f"token {self._token}",
        }
        user_agent = self._client.headers.get("user-agent")
        if user_agent is not None:
            headers["User-Agent"] = user_agent
        request = httpx.Request(
            "GET",
            url,
            headers=headers,
            extensions={"timeout": self._client.timeout.as_dict()},
        )
        try:
            return await self._client.send(
                request, auth=None, stream=True, follow_redirects=False
            )
        except INFRA_FAILURE_TYPES:
            raise SuseGitError("transport") from None


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def _decode(content: bytes) -> Any:
    try:
        return decode_json(content)
    except ValueError:
        # Every decoding failure (docs/conventions.md, External JSON
        # Decoding), including JSONDecodeError, UnicodeDecodeError, and
        # JSONNestingError.
        raise SuseGitError("invalid_response") from None


def _validate[M: BaseModel](model: type[M], body: Any) -> M:
    try:
        return model.model_validate(body)
    except ValidationError:
        # Raised from None: the validation error renders input values.
        raise SuseGitError("invalid_response") from None


def _total_count(headers: httpx.Headers) -> int:
    values = headers.get_list("x-total-count")
    if len(values) != 1:
        raise SuseGitError("invalid_response")
    value = values[0]
    if not (value.isascii() and value.isdigit()) or len(value) > 10:
        raise SuseGitError("invalid_response")
    total = int(value)
    if total > MAX_INTEGER:
        raise SuseGitError("invalid_response")
    return total


def _listing(body: list[Any], *, directory: str | None) -> tuple[RepositoryFile, ...]:
    try:
        listed = _LISTED_FILES.validate_python(body)
    except ValidationError:
        raise SuseGitError("invalid_response") from None
    files: list[RepositoryFile] = []
    for item in listed:
        expected = item.name if directory is None else f"{directory}/{item.name}"
        if "/" in item.name or item.name in (".", "..") or item.path != expected:
            raise SuseGitError("invalid_response")
        files.append(
            RepositoryFile(type=item.type, name=item.name, path=item.path, sha=item.sha)
        )
    return tuple(files)


def _repository(full_name: str) -> GitRepository:
    try:
        return GitRepository.from_full_name(full_name)
    except ValueError:
        raise SuseGitError("invalid_response") from None


def _pull_request(body: Any) -> PullRequest:
    model = _validate(_PullRequest, body)
    state: PullRequestState = "open"
    closed_at: datetime | None = None
    if model.state == "closed":
        if model.closed_at is None:
            raise SuseGitError("invalid_response")
        state = "merged" if model.merged else "closed"
        closed_at = model.closed_at
    if not model.merge_base and state != "closed":
        raise SuseGitError("invalid_response")
    return PullRequest(
        repository=_repository(model.base.repo.full_name),
        number=model.number,
        state=state,
        created_at=model.created_at,
        closed_at=closed_at,
        head_commit=model.head.sha,
        merge_base=model.merge_base or None,
        base_branch=model.base.ref,
    )


def _search_item(body: Any) -> tuple[GitRepository, int, str]:
    model = _validate(_SearchItem, body)
    return _repository(model.repository.full_name), model.number, model.body


def _pull_request_lines(body: str) -> Iterator[tuple[str, str]]:
    """The repository and number of every `PR:` line of `body`: a line,
    separated by line feeds, that without surrounding whitespace is exactly
    `PR: {repository}!{number}` (git-track-release-detection.md, External
    Contract, Search)."""
    for line in body.split("\n"):
        match = _PULL_REQUEST_LINE.fullmatch(line.strip())
        if match is not None:
            yield match[1], match[2]


def _names_pull_request(body: str, repository: GitRepository, number: int) -> bool:
    """Whether a `PR:` line of `body` names `repository!number`, the
    repository in any letter case."""
    wanted = repository.full_name.casefold()
    return any(
        named.casefold() == wanted and named_number == str(number)
        for named, named_number in _pull_request_lines(body)
    )


def named_pull_request_repositories(body: str) -> tuple[GitRepository, ...]:
    """The repositories of the `PR:` lines of `body` that have the form
    `{owner}/{name}`, both segments satisfying the segment rule of
    `GitRepository`; in order of first occurrence, each once without regard
    to letter case.

    Pure. Every other line, including a `PR:` line whose repository has
    another form, is ignored; the numbers of the lines are not returned.
    """
    named: dict[str, GitRepository] = {}
    for full_name, _number in _pull_request_lines(body):
        try:
            repository = GitRepository.from_full_name(full_name)
        except ValueError:
            continue
        named.setdefault(repository.full_name.casefold(), repository)
    return tuple(named.values())
