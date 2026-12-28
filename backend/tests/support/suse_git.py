"""Shared `src.suse.de` fixtures and a fake server for Gitea and SMELT.

The JSON files under `backend/tests/fixtures/suse_git/` are live Gitea API
responses of `https://src.suse.de/api/v1` (Gitea 28.5.0), captured
read-only on 2026-12-28 with an access token and sanitized before they were
saved (docs/conventions.md, External Integration Contract Verification):

- every user object (`login`, `username`, `full_name`, `email`, `id`,
  `avatar_url`, and the other personal fields) was replaced with a
  deterministic fictional user `fictional-user-N`, and every occurrence of
  a replaced login, name, or email elsewhere, such as the owner of a fork
  in `full_name`, `html_url`, or `ssh_url`, with the same fictional value;
- every pull request `title` and `body`, commit `message`, signature
  `payload` and `signature`, repository `description`, and the `ref` and
  `label` of a pull request head (a fork branch) were replaced with
  fictional text. A search result keeps the one `PR: pool/curl!27` line that
  the search looked for; the pull requests are published fixes;
- structure, key order, types, nullness, numbers, commit IDs, times, and the
  names of the `pool` and `products` repositories are kept as served.

`responses.json` records, for every capture, the request path, the HTTP
status, the `Content-Type`, and `X-Total-Count`, together with the HTTP
404, 401, and 403 statuses observed for an absent package, an absent pull
request, an invalid token, and an anonymous request. `changelog.changes` is
a fictional changelog in the live format (`raw_changelog` in the manifest):
entries separated by a line of 67 hyphens, each starting with a date line;
it adds a line of 59 hyphens, a CVE ID that has another as its prefix, and
an old entry that is not valid UTF-8. No live changelog text is kept.

The `maintained_codestream_*.json` files under `fixtures/smelt/` are live
SMELT `experimental/v2/maintained/?codestream_name=...` responses (SMELT
v3.103.1) captured anonymously on the same day for `SUSE:SLFO:1.2`
(`slfo`), `SUSE:ALP:Source:Standard:Core:1.0` (`sha1`),
`SUSE:SLFO:Products:MultiLinuxManagerTools:SL-Micro-6` (`directory`), and
an unknown name (`unknown`). As for the other maintained captures,
`product_definition.url` was replaced with a fictional
`build.example.invalid` URL and `binary_packages` was trimmed to its first
element. The consumed `codestream.url` is kept. No personal identifier was
present.

`GitServer` is an `httpx.MockTransport` handler that serves registered
responses by exact URL, records every request, and fails a test loudly
(`AssertionError`) for an unregistered URL.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable, Mapping
from pathlib import Path
from typing import Any, Final

import httpx
import pytest

from app.services.packages.smelt_codestream_location import codestream_lookup_url
from app.services.packages.suse_git_client import API_URL

FIXTURE_DIR: Final = Path(__file__).resolve().parents[1] / "fixtures" / "suse_git"
SMELT_FIXTURE_DIR: Final = Path(__file__).resolve().parents[1] / "fixtures" / "smelt"

SMELT_TEST_API_URL: Final = "https://smelt.example.test/api"
"""A fictional, validated `SMELT_API_URL`."""

TEST_TOKEN: Final = "Fictional-Suse-Git-Token-0001"
"""A fictional `SUSE_GIT_TOKEN`."""

USER_AGENT: Final = "Sentinel/test (suse_git; +https://github.com/vulnwatch/sentinel)"

COMMIT_SHA1: Final = "1" * 40
COMMIT_SHA256: Final = "2" * 64
OTHER_COMMIT: Final = "3" * 64

Responder = Callable[[httpx.Request], httpx.Response]

REJECTED_URLS: Final = [
    pytest.param("http://src.suse.de/products/SLFO#slfo-1.2", id="http_scheme"),
    pytest.param("HTTPS://src.suse.de/products/SLFO#slfo-1.2", id="upper_scheme"),
    pytest.param("ssh://src.suse.de/products/SLFO#slfo-1.2", id="ssh_scheme"),
    pytest.param("https://other.example.test/products/SLFO#slfo-1.2", id="other_host"),
    pytest.param("https://SRC.SUSE.DE/products/SLFO#slfo-1.2", id="upper_host"),
    pytest.param("https://src.suse.de.example.test/products/SLFO#b", id="suffix_host"),
    pytest.param("https://src.suse.de:443/products/SLFO#slfo-1.2", id="port"),
    pytest.param("https://user@src.suse.de/products/SLFO#slfo-1.2", id="user_info"),
    pytest.param("https://src.suse.de/products/SLFO?x=1#slfo-1.2", id="query"),
    pytest.param("https://src.suse.de/products/SLFO", id="no_branch"),
    pytest.param("https://src.suse.de/products/SLFO#", id="empty_branch"),
    pytest.param("https://src.suse.de/products/SLFO#a#b", id="two_fragments"),
    pytest.param("https://src.suse.de/products/SLFO#.", id="dot_branch"),
    pytest.param("https://src.suse.de/products/SLFO#..", id="dot_dot_branch"),
    pytest.param("https://src.suse.de/SLFO#slfo-1.2", id="one_segment"),
    pytest.param("https://src.suse.de/products/SLFO/x#slfo-1.2", id="three_segments"),
    pytest.param("https://src.suse.de/products/SLFO/#slfo-1.2", id="trailing_slash"),
    pytest.param("https://src.suse.de//SLFO#slfo-1.2", id="empty_owner"),
    pytest.param("https://src.suse.de/products/..#slfo-1.2", id="dot_dot"),
    pytest.param("https://src.suse.de/products/SL%46O#slfo-1.2", id="percent"),
    pytest.param("https://src.suse.de/products/SLFO#slfo 1.2", id="space"),
    pytest.param("https://src.suse.de/products/SLFO#slfo-1.2\n", id="newline"),
    pytest.param("//src.suse.de/products/SLFO#slfo-1.2", id="no_scheme"),
    pytest.param("products/SLFO#slfo-1.2", id="relative"),
]
"""Codestream addresses of another form than the accepted one
(git-track-release-detection.md, Codestream Location), as `url`."""


def load_fixture(name: str) -> Any:
    """One sanitized live Gitea response as parsed JSON."""
    return json.loads((FIXTURE_DIR / f"{name}.json").read_text(encoding="utf-8"))


def load_manifest() -> dict[str, Any]:
    """The capture manifest `responses.json`."""
    data: dict[str, Any] = json.loads(
        (FIXTURE_DIR / "responses.json").read_text(encoding="utf-8")
    )
    return data


def load_changelog() -> bytes:
    """The fictional changelog in the live format."""
    return (FIXTURE_DIR / "changelog.changes").read_bytes()


def load_smelt_fixture(name: str) -> Any:
    """One live SMELT codestream lookup response as parsed JSON."""
    path = SMELT_FIXTURE_DIR / f"maintained_codestream_{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def gitea(path: str) -> str:
    """The full URL of a Gitea API path such as `/repos/pool/curl`."""
    return f"{API_URL}{path}"


def smelt(codestream_name: str) -> str:
    """The lookup URL of `codestream_name` under `SMELT_TEST_API_URL`."""
    return codestream_lookup_url(SMELT_TEST_API_URL, codestream_name)


def json_response(
    body: Any,
    *,
    status: int = 200,
    total: int | str | None = None,
    headers: Mapping[str, str | bytes] | None = None,
) -> Responder:
    """A JSON response; `total` sets `X-Total-Count`."""
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return raw_response(
        content,
        status=status,
        headers={
            "content-type": "application/json;charset=utf-8",
            **({} if total is None else {"x-total-count": str(total)}),
            **(headers or {}),
        },
    )


def raw_response(
    content: bytes = b"",
    *,
    status: int = 200,
    headers: Mapping[str, str | bytes] | None = None,
) -> Responder:
    """Serve `content` undecoded as a stream: a content coding is applied
    when the body is read, as for a network response."""

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status,
            stream=httpx.ByteStream(content),
            headers=[
                (key.encode(), value if isinstance(value, bytes) else value.encode())
                for key, value in (headers or {}).items()
            ],
            request=request,
        )

    return respond


class FailingBody(httpx.AsyncByteStream):
    """A body whose transfer fails with `error` after the headers arrived."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"commit": '
        raise self._error


class TrackedBody(httpx.AsyncByteStream):
    """A body that records whether the response was closed."""

    def __init__(self, content: bytes) -> None:
        self._content = content
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._content

    async def aclose(self) -> None:
        self.closed = True


def stream_response(stream: httpx.AsyncByteStream, *, status: int = 200) -> Responder:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, stream=stream, request=request)

    return respond


def raising(error: Exception) -> Responder:
    def respond(request: httpx.Request) -> httpx.Response:
        raise error

    return respond


class GitServer:
    """Serves registered responses by exact URL and records requests."""

    def __init__(self) -> None:
        self.routes: dict[str, Responder] = {}
        self.requests: list[httpx.Request] = []

    def add(self, url: str, responder: Responder) -> None:
        self.routes[url] = responder

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        responder = self.routes.get(url)
        if responder is None:
            msg = f"unexpected request: {url}"
            raise AssertionError(msg)
        return responder(request)

    def client(self, **options: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(self.handler),
            headers={"user-agent": USER_AGENT, **options.pop("headers", {})},
            **options,
        )

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]


def pull_request(
    number: int,
    *,
    repository: str = "pool/example-package",
    state: str = "open",
    merged: bool = False,
    base_branch: str = "slfo-1.2",
    head: str = COMMIT_SHA256,
    merge_base: str = OTHER_COMMIT,
    created_at: str = "2026-12-10T10:15:00+01:00",
    closed_at: str | None = None,
) -> dict[str, Any]:
    """A pull request item with the consumed fields in the live shape."""
    if state == "closed" and closed_at is None:
        closed_at = "2026-12-11T09:00:00+01:00"
    return {
        "id": 100000 + number,
        "number": number,
        "title": "Fictional pull request title",
        "body": "Fictional description of the change.",
        "state": state,
        "merged": merged,
        "created_at": created_at,
        "closed_at": closed_at,
        "merge_base": merge_base,
        "head": {"label": "fictional-branch", "ref": "fictional-branch", "sha": head},
        "base": {
            "label": base_branch,
            "ref": base_branch,
            "sha": OTHER_COMMIT,
            "repo": {"full_name": repository},
        },
    }


def search_item(
    number: int, *, repository: str = "products/SLFO", body: str = ""
) -> dict[str, Any]:
    """An issue search item with the consumed fields in the live shape."""
    owner, _, name = repository.partition("/")
    return {
        "id": 200000 + number,
        "number": number,
        "body": body,
        "repository": {"id": 1, "name": name, "owner": owner, "full_name": repository},
    }
