"""The location of a Git codestream, read from SMELT.

Implements docs/features/packages/git-track-release-detection.md (Sources
of a Track: Codestream Location; External Contract: Codestream lookup): one
anonymous GET of
`{SMELT_API_URL}/experimental/v2/maintained/?codestream_name={reference}`
`&include_reactive_ltss=true&include_eol=true&page=1&page_size=1`, with no
redirect following, and the validation of the address it returns.

- An empty result means that SMELT does not know the codestream
  (`codestream_unknown`).
- A missing, null, or empty `url`, or a `url` of another form than
  `https://src.suse.de/{owner}/{repository}#{branch}`, is
  `unsupported_repository`.
- Any other outcome, including a result that does not name the requested
  codestream with the type `SLFO`, raises `CodestreamLookupError`.

The address is only parsed, never requested: `src.suse.de` requests are
built from the constant origin of `suse_git_client`, so the access token
never reaches another host. The helper performs network I/O only: it opens
no database session and acquires no lock.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from app.config import settings
from app.services.http_client import ACCEPT_ENCODING, INFRA_FAILURE_TYPES
from app.services.json_decoding import decode_json
from app.services.packages.suse_git_client import (
    SUSE_GIT_ORIGIN,
    GitRepository,
    RequestWaiter,
)

CodestreamLookupFailureCategory = Literal[
    "transport", "http_status", "invalid_response"
]
CodestreamUnobservableReason = Literal["codestream_unknown", "unsupported_repository"]

_LOCATION_PREFIX: Final = f"{SUSE_GIT_ORIGIN}/"
_PRINTABLE_ASCII: Final = re.compile(r"[\x21-\x7e]+")


@dataclass(frozen=True, slots=True)
class CodestreamLocation:
    """The repository and branch of a codestream on `src.suse.de`."""

    repository: GitRepository
    branch: str


@dataclass(frozen=True, slots=True)
class CodestreamUnobservable:
    """SMELT does not locate the codestream in an accepted form."""

    reason: CodestreamUnobservableReason


class CodestreamLookupError(Exception):
    """SMELT did not produce a valid expected response.

    Carries only a bounded `category` and the HTTP status code when a
    response exists; never a URL or a response body.
    """

    def __init__(
        self,
        category: CodestreamLookupFailureCategory,
        *,
        http_status: int | None = None,
    ) -> None:
        super().__init__(category)
        self.category: CodestreamLookupFailureCategory = category
        self.http_status = http_status


class _Model(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", frozen=True)


class _Codestream(_Model):
    name: str
    type: str
    url: str | None = None


class _Result(_Model):
    codestream: _Codestream


class _Data(_Model):
    results: list[_Result]


class _Envelope(_Model):
    status: Literal["success"]
    data: _Data


def parse_codestream_url(url: str) -> CodestreamLocation | None:
    """The location that `url` names, or `None` for any other form.

    Accepts exactly `https://src.suse.de/{owner}/{repository}#{branch}`:
    no port, user information, or query, two path segments that form a
    `GitRepository`, and a fragment of printable ASCII that can name a
    branch: neither empty nor `.` or `..`.
    """
    if _PRINTABLE_ASCII.fullmatch(url) is None or not url.startswith(_LOCATION_PREFIX):
        return None
    address, separator, branch = url[len(_LOCATION_PREFIX) :].partition("#")
    if not separator or branch in ("", ".", "..") or "#" in branch or "?" in address:
        return None
    segments = address.split("/")
    if len(segments) != 2:
        return None
    try:
        repository = GitRepository(segments[0], segments[1])
    except ValueError:
        return None
    return CodestreamLocation(repository=repository, branch=branch)


def codestream_lookup_url(api_url: str, codestream_name: str) -> str:
    """The lookup URL for a canonical `SMELT_API_URL`."""
    return (
        f"{api_url}/experimental/v2/maintained/"
        f"?codestream_name={quote(codestream_name, safe='')}"
        "&include_reactive_ltss=true&include_eol=true&page=1&page_size=1"
    )


async def fetch_codestream_location(
    client: httpx.AsyncClient,
    *,
    codestream_name: str,
    waiter: RequestWaiter | None = None,
) -> CodestreamLocation | CodestreamUnobservable:
    """The location of `codestream_name` that SMELT returns now.

    `client` is the caller's shared HTTP client; `waiter` is awaited before
    the request. Raises `CodestreamLookupError` when SMELT did not produce
    a valid expected response, and `ValueError` before any request for an
    empty name.
    """
    if not codestream_name:
        msg = "codestream_name is empty"
        raise ValueError(msg)
    url = codestream_lookup_url(settings.smelt_api_url, codestream_name)
    body = await _fetch_body(client, url, waiter)
    try:
        results = _Envelope.model_validate(body).data.results
    except ValidationError:
        # Raised from None: the validation error renders input values.
        raise CodestreamLookupError("invalid_response", http_status=200) from None
    if not results:
        return CodestreamUnobservable(reason="codestream_unknown")
    codestream = results[0].codestream
    if (
        len(results) != 1
        or codestream.name != codestream_name
        or codestream.type != "SLFO"
    ):
        raise CodestreamLookupError("invalid_response", http_status=200)
    location = None if not codestream.url else parse_codestream_url(codestream.url)
    if location is None:
        return CodestreamUnobservable(reason="unsupported_repository")
    return location


async def _fetch_body(
    client: httpx.AsyncClient, url: str, waiter: RequestWaiter | None
) -> Any:
    """Request `url` anonymously and decode an HTTP 200 body.

    The request is built on its own, so no default header, credential, or
    cookie of the client is sent, and no redirect is followed. Any other
    status fails without reading the body.
    """
    if waiter is not None:
        await waiter.wait()
    headers = {"Accept": "application/json", "Accept-Encoding": ACCEPT_ENCODING}
    user_agent = client.headers.get("user-agent")
    if user_agent is not None:
        headers["User-Agent"] = user_agent
    request = httpx.Request(
        "GET", url, headers=headers, extensions={"timeout": client.timeout.as_dict()}
    )
    try:
        response = await client.send(
            request, auth=None, stream=True, follow_redirects=False
        )
    except INFRA_FAILURE_TYPES:
        raise CodestreamLookupError("transport") from None
    try:
        status = response.status_code
        if status != 200:
            raise CodestreamLookupError("http_status", http_status=status)
        try:
            content = await response.aread()
        except INFRA_FAILURE_TYPES:
            raise CodestreamLookupError("transport", http_status=status) from None
        except httpx.DecodingError:
            raise CodestreamLookupError(
                "invalid_response", http_status=status
            ) from None
    finally:
        await response.aclose()
    try:
        return decode_json(content)
    except ValueError:
        # Every decoding failure (docs/conventions.md, External JSON
        # Decoding), including JSONDecodeError and JSONNestingError.
        raise CodestreamLookupError("invalid_response", http_status=200) from None
