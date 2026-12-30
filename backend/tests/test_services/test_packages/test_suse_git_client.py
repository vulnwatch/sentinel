"""Unit tests of the src.suse.de client.

docs/features/packages/git-track-release-detection.md: External Contract
(values, lists, search, HTTP 404, invalid responses), Security and Privacy,
and Testing Requirements 7 (lists), 14 (the token), and 17 (no personal
data or token in errors); the named repositories of the `PR:` lines of a
pull request event (RabbitMQ Pull Request Acceleration;
docs/features/integrations/ibs-rabbitmq-integration.md, Pull Request
Events); docs/conventions.md (External String
Admissibility, External JSON Decoding).
"""

from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from app.services.packages.suse_git_client import (
    API_URL,
    MAX_INTEGER,
    PAGE_LIMIT,
    GitRepository,
    OtherEntry,
    SuseGitClient,
    SuseGitError,
    SuseGitNotFoundError,
    SuseGitUnauthorizedError,
    is_object_id,
    named_pull_request_repositories,
)
from tests.support.inadmissible import INADMISSIBLE_CHARACTERS, json_bytes
from tests.support.json_decoding import (
    NESTED_ARRAY,
    OVERSIZED_INTEGER,
    limit_parser_nesting,
)
from tests.support.suse_git import (
    COMMIT_SHA1,
    COMMIT_SHA256,
    OTHER_COMMIT,
    TEST_TOKEN,
    USER_AGENT,
    FailingBody,
    GitServer,
    Responder,
    TrackedBody,
    gitea,
    json_response,
    pull_request,
    raising,
    raw_response,
    search_item,
    stream_response,
)

POOL = GitRepository("example-pool", "example-package")
CODESTREAM = GitRepository("example-products", "EXAMPLE")
BRANCH = "example-1.0"
BRANCH_URL = gitea(f"/repos/example-products/EXAMPLE/branches/{BRANCH}")
PULL_URL = gitea("/repos/example-pool/example-package/pulls/12")


def _open_page(page: int) -> str:
    return gitea(
        f"/repos/example-pool/example-package/pulls?state=open&base_branch={BRANCH}"
        f"&sort=recentupdate&limit={PAGE_LIMIT}&page={page}"
    )


def _closed_page(page: int) -> str:
    return gitea(
        f"/repos/example-pool/example-package/pulls?state=closed&base_branch={BRANCH}"
        f"&sort=recentupdate&limit={PAGE_LIMIT}&page={page}"
    )


def _search_page(page: int, number: int = 12) -> str:
    return gitea(
        "/repos/issues/search?type=pulls&owner=example-products&state=all"
        f"&q=example-pool%2Fexample-package%21{number}&limit={PAGE_LIMIT}&page={page}"
    )


def _pulls(numbers: range | list[int], **fields: Any) -> list[dict[str, Any]]:
    fields.setdefault("repository", POOL.full_name)
    fields.setdefault("base_branch", BRANCH)
    return [pull_request(number, **fields) for number in numbers]


async def _call(server: GitServer, method: str, *args: Any, **kwargs: Any) -> Any:
    async with server.client() as http:
        client = SuseGitClient(http, token=TEST_TOKEN)
        return await getattr(client, method)(*args, **kwargs)


async def _branch(responder: Responder) -> tuple[GitServer, Any]:
    server = GitServer()
    server.add(BRANCH_URL, responder)
    return server, await _call(server, "get_branch_commit", CODESTREAM, BRANCH)


async def _failure(
    server: GitServer, method: str, *args: Any, **kwargs: Any
) -> SuseGitError:
    with pytest.raises(SuseGitError) as caught:
        await _call(server, method, *args, **kwargs)
    return caught.value


def _server(url: str, responder: Responder) -> GitServer:
    server = GitServer()
    server.add(url, responder)
    return server


@pytest.mark.unit
class TestGitRepository:
    @pytest.mark.parametrize(
        ("owner", "name"),
        [
            ("pool", "curl"),
            ("pool", "libxml__"),
            ("ALP-pool", "python3.11"),
            ("a", "b"),
        ],
    )
    def test_repository_with_valid_segments_is_accepted(
        self, owner: str, name: str
    ) -> None:
        repository = GitRepository(owner, name)
        assert repository.full_name == f"{owner}/{name}"

    def test_repository_with_255_character_full_name_is_accepted(self) -> None:
        repository = GitRepository("a", "x" * 253)
        assert len(repository.full_name) == 255

    @pytest.mark.parametrize(
        ("owner", "name"),
        [
            ("", "curl"),
            ("pool", ""),
            ("pool", "."),
            ("..", "curl"),
            ("pool", "a/b"),
            ("pool", "lib xml"),
            ("pool", "libxml++"),
            ("pool", "caf\u00e9"),
            ("pool", "x" * 251),
        ],
        ids=[
            "empty_owner",
            "empty_name",
            "dot_name",
            "dot_dot_owner",
            "slash",
            "space",
            "plus",
            "non_ascii",
            "full_name_of_256_characters",
        ],
    )
    def test_repository_with_invalid_segments_raises_value_error(
        self, owner: str, name: str
    ) -> None:
        with pytest.raises(ValueError, match=r"invalid src\.suse\.de repository"):
            GitRepository(owner, name)

    def test_same_as_ignores_letter_case(self) -> None:
        assert GitRepository("Pool", "LibXML").same_as(GitRepository("pool", "libxml"))
        assert not GitRepository("pool", "a").same_as(GitRepository("pool", "b"))

    def test_from_full_name_with_two_segments_parses_otherwise_raises(self) -> None:
        assert GitRepository.from_full_name("pool/curl") == GitRepository(
            "pool", "curl"
        )
        with pytest.raises(ValueError, match="invalid"):
            GitRepository.from_full_name("curl")
        with pytest.raises(ValueError, match="invalid"):
            GitRepository.from_full_name("pool/curl/extra")


@pytest.mark.unit
class TestObjectIds:
    @pytest.mark.parametrize(
        "value", [COMMIT_SHA1, COMMIT_SHA256, "0123456789abcdef" * 4]
    )
    def test_object_id_of_40_or_64_lowercase_hex_is_accepted(self, value: str) -> None:
        assert is_object_id(value)

    @pytest.mark.parametrize(
        "value", ["", "a" * 39, "a" * 41, "a" * 63, "a" * 65, "A" * 40, "g" * 40]
    )
    def test_object_id_of_other_form_is_rejected(self, value: str) -> None:
        assert not is_object_id(value)

    @pytest.mark.parametrize("commit", [COMMIT_SHA1, COMMIT_SHA256])
    async def test_branch_commit_of_sha1_or_sha256_is_returned(
        self, commit: str
    ) -> None:
        _, result = await _branch(json_response({"commit": {"id": commit}}))
        assert result == commit

    @pytest.mark.parametrize("commit", ["A" * 40, "a" * 50, "", None, 1])
    async def test_invalid_branch_commit_is_invalid_response(self, commit: Any) -> None:
        server = _server(BRANCH_URL, json_response({"commit": {"id": commit}}))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert error.category == "invalid_response"

    async def test_invalid_commit_argument_raises_before_any_request(self) -> None:
        server = GitServer()
        with pytest.raises(ValueError, match="commit must be"):
            await _call(server, "list_files", POOL, commit="HEAD")
        assert server.requests == []


@pytest.mark.unit
class TestRequests:
    async def test_request_with_client_defaults_sends_only_token_and_user_agent(
        self,
    ) -> None:
        entry_url = gitea(
            f"/repos/example-products/EXAMPLE/contents/example-package"
            f"?ref={COMMIT_SHA256}"
        )
        server = GitServer()
        server.add(BRANCH_URL, json_response({"commit": {"id": COMMIT_SHA256}}))
        server.add(entry_url, json_response({"type": "file"}))
        async with server.client(
            headers={"x-default": "client-default"},
            cookies={"session": "client-cookie"},
            params={"apikey": "fictional-param"},
            auth=("fictional-user", "fictional-pass"),
            timeout=httpx.Timeout(10.0, read=120.0),
        ) as http:
            # Control: the client attaches every default to an ordinary request.
            control = http.build_request("GET", BRANCH_URL)
            assert control.headers["x-default"] == "client-default"
            assert control.headers["cookie"] == "session=client-cookie"
            assert control.url.query == b"apikey=fictional-param"
            timeout = http.timeout.as_dict()
            client = SuseGitClient(http, token=TEST_TOKEN)
            await client.get_branch_commit(CODESTREAM, BRANCH)
            await client.get_package_entry(
                CODESTREAM, "example-package", commit=COMMIT_SHA256
            )
        assert timeout == {"connect": 10.0, "read": 120.0, "write": 10.0, "pool": 10.0}
        assert server.urls == [BRANCH_URL, entry_url]
        branch_request, entry_request = server.requests
        assert branch_request.url.query == b""
        assert entry_request.url.query == f"ref={COMMIT_SHA256}".encode()
        for request in server.requests:
            assert request.method == "GET"
            assert request.url.host == "src.suse.de"
            assert request.url.scheme == "https"
            assert set(request.headers) == {
                "host",
                "accept",
                "accept-encoding",
                "authorization",
                "user-agent",
            }
            # The token, not the client's Basic credentials.
            assert request.headers.get_list("authorization") == [f"token {TEST_TOKEN}"]
            assert request.headers["user-agent"] == USER_AGENT
            assert request.headers["accept"] == "application/json"
            assert request.headers["accept-encoding"] == "gzip, deflate"
            assert request.extensions["timeout"] == timeout

    async def test_request_of_client_without_user_agent_sends_none(self) -> None:
        server = _server(BRANCH_URL, json_response({"commit": {"id": COMMIT_SHA256}}))
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(server.handler), headers={}
        ) as http:
            # httpx sets a default `python-httpx/...` User-Agent on every client.
            del http.headers["user-agent"]
            await SuseGitClient(http, token=TEST_TOKEN).get_branch_commit(
                CODESTREAM, BRANCH
            )
        (request,) = server.requests
        assert "user-agent" not in request.headers
        assert request.headers["authorization"] == f"token {TEST_TOKEN}"

    async def test_values_are_percent_encoded(self) -> None:
        server = GitServer()
        server.add(
            gitea(f"/repos/pool/SLFO/contents/libxml%2B%2B?ref={COMMIT_SHA256}"),
            json_response({"type": "file"}),
        )
        server.add(
            gitea("/repos/pool/SLFO/branches/feature%2Fx"),
            json_response({"commit": {"id": COMMIT_SHA256}}),
        )
        async with server.client() as http:
            client = SuseGitClient(http, token=TEST_TOKEN)
            repository = GitRepository("pool", "SLFO")
            entry = await client.get_package_entry(
                repository, "libxml++", commit=COMMIT_SHA256
            )
            await client.get_branch_commit(repository, "feature/x")
        assert entry == OtherEntry(entry_type="file")

    async def test_base_branch_with_reserved_characters_is_percent_encoded(
        self,
    ) -> None:
        url = gitea(
            "/repos/example-pool/example-package/pulls?state=open"
            f"&base_branch=fictional%2Bx%26y&sort=recentupdate&limit={PAGE_LIMIT}"
            "&page=1"
        )
        server = _server(url, json_response([], total=0))
        pulls = await _call(
            server,
            "list_pull_requests",
            POOL,
            base_branch="fictional+x&y",
            state="open",
        )
        assert pulls == ()
        (request,) = server.requests
        assert str(request.url) == url
        assert request.url.params["base_branch"] == "fictional+x&y"
        assert request.url.params["sort"] == "recentupdate"

    async def test_waiter_precedes_every_request(self) -> None:
        events: list[str] = []

        class Waiter:
            async def wait(self) -> None:
                events.append("wait")

        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=60))
        server.add(_open_page(2), json_response(_pulls(range(51, 61)), total=60))
        original = server.handler

        def handler(request: httpx.Request) -> httpx.Response:
            events.append("request")
            return original(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = SuseGitClient(http, token=TEST_TOKEN, waiter=Waiter())
            await client.list_pull_requests(POOL, base_branch=BRANCH, state="open")
        assert events == ["wait", "request", "wait", "request"]

    @pytest.mark.parametrize(
        "url",
        [
            "https://other.example.test/api/v1/repos/a/b",
            "https://src.suse.de/api/v1",
            "https://src.suse.de/api/v10/repos/a/b",
            "https://src.suse.de.example.test/api/v1/repos/a/b",
        ],
    )
    async def test_url_outside_the_api_is_never_sent(self, url: str) -> None:
        server = GitServer()
        async with server.client() as http:
            client = SuseGitClient(http, token=TEST_TOKEN)
            with pytest.raises(ValueError, match=r"outside the src\.suse\.de API"):
                await client._send(url, accept="application/json")
        assert server.requests == []

    def test_empty_token_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="SUSE_GIT_TOKEN is empty"):
            SuseGitClient(httpx.AsyncClient(), token="")

    def test_representation_has_no_token(self) -> None:
        client = SuseGitClient(httpx.AsyncClient(), token=TEST_TOKEN)
        assert TEST_TOKEN not in repr(client)

    @pytest.mark.parametrize(
        ("method", "args", "kwargs"),
        [
            ("get_branch_commit", (CODESTREAM, ""), {}),
            ("get_branch_commit", (CODESTREAM, ".."), {}),
            ("get_package_entry", (CODESTREAM, ""), {"commit": COMMIT_SHA256}),
            ("get_package_entry", (CODESTREAM, "a/b"), {"commit": COMMIT_SHA256}),
            ("get_package_entry", (CODESTREAM, ".."), {"commit": COMMIT_SHA256}),
            ("list_files", (POOL,), {"commit": COMMIT_SHA256, "directory": "a/../b"}),
            ("read_file", (POOL, "../x"), {"commit": COMMIT_SHA256}),
            ("read_file", (POOL, ""), {"commit": COMMIT_SHA256}),
            ("list_pull_requests", (POOL,), {"base_branch": "", "state": "open"}),
            ("get_pull_request", (POOL, 0), {}),
            ("get_pull_request", (POOL, MAX_INTEGER + 1), {}),
            (
                "search_codestream_pull_requests",
                (CODESTREAM,),
                {"package_repository": POOL, "package_number": 0},
            ),
        ],
    )
    async def test_invalid_arguments_raise_before_any_request(
        self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> None:
        server = GitServer()
        with pytest.raises(ValueError):  # noqa: PT011 — each case has its own message
            await _call(server, method, *args, **kwargs)
        assert server.requests == []


@pytest.mark.unit
class TestStatuses:
    async def test_branch_http_401_raises_unauthorized(self) -> None:
        server = _server(BRANCH_URL, json_response({"message": "x"}, status=401))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert isinstance(error, SuseGitUnauthorizedError)
        assert (error.category, error.http_status) == ("unauthorized", 401)

    async def test_branch_http_404_raises_not_found(self) -> None:
        server = _server(BRANCH_URL, json_response({"message": "x"}, status=404))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert isinstance(error, SuseGitNotFoundError)
        assert (error.category, error.http_status) == ("http_status", 404)

    @pytest.mark.parametrize("status", [403, 429, 500, 503])
    async def test_branch_other_status_raises_http_status(self, status: int) -> None:
        server = _server(BRANCH_URL, json_response({"message": "x"}, status=status))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert (error.category, error.http_status) == ("http_status", status)
        assert not isinstance(error, SuseGitNotFoundError)

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    async def test_redirect_of_following_client_is_not_followed(
        self, status: int
    ) -> None:
        server = _server(
            BRANCH_URL,
            raw_response(
                status=status, headers={"location": "https://other.example.test/x"}
            ),
        )
        server.add("https://other.example.test/x", json_response({}))
        async with server.client(
            follow_redirects=True, auth=("fictional-user", "fictional-pass")
        ) as http:
            with pytest.raises(SuseGitError) as caught:
                await SuseGitClient(http, token=TEST_TOKEN).get_branch_commit(
                    CODESTREAM, BRANCH
                )
        error = caught.value
        assert (error.category, error.http_status) == ("http_status", status)
        assert server.urls == [BRANCH_URL]
        (request,) = server.requests
        assert request.headers.get_list("authorization") == [f"token {TEST_TOKEN}"]

    @pytest.mark.parametrize(
        "error",
        [
            httpx.ConnectError("fictional"),
            httpx.ReadTimeout("fictional"),
            httpx.RemoteProtocolError("fictional"),
        ],
    )
    async def test_transport_error_raises_transport(self, error: Exception) -> None:
        server = _server(BRANCH_URL, raising(error))
        failure = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert (failure.category, failure.http_status) == ("transport", None)

    async def test_body_transfer_failure_is_transport(self) -> None:
        server = _server(
            BRANCH_URL, stream_response(FailingBody(httpx.ReadError("fictional")))
        )
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert (error.category, error.http_status) == ("transport", 200)

    @pytest.mark.parametrize("status", [200, 500])
    async def test_response_of_any_status_is_closed(self, status: int) -> None:
        body = TrackedBody(json.dumps({"commit": {"id": COMMIT_SHA256}}).encode())
        server = _server(BRANCH_URL, stream_response(body, status=status))
        with contextlib.suppress(SuseGitError):
            await _call(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert body.closed

    async def test_undecodable_content_coding_is_invalid_response(self) -> None:
        server = _server(
            BRANCH_URL, raw_response(b"not gzip", headers={"content-encoding": "gzip"})
        )
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert error.category == "invalid_response"


@pytest.mark.unit
class TestInvalidJson:
    @pytest.mark.parametrize(
        "content",
        [b"", b"not json", b"\xff\xfe", b"[1, 2", b'{"commit": '],
        ids=["empty", "text", "encoding", "unterminated_array", "unterminated"],
    )
    async def test_malformed_body_is_invalid_response(self, content: bytes) -> None:
        server = _server(BRANCH_URL, raw_response(content))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert (error.category, error.http_status) == ("invalid_response", None)

    async def test_nesting_beyond_the_parser_limit_is_invalid_response(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = f'{{"commit": {{"id": "{COMMIT_SHA256}"}}, "x": {NESTED_ARRAY}}}'
        limit_parser_nesting(monkeypatch)
        server = _server(BRANCH_URL, raw_response(body.encode()))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert error.category == "invalid_response"

    async def test_deeply_nested_document_is_invalid_response(self) -> None:
        server = _server(BRANCH_URL, raw_response(b"[" * 100_000))
        error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
        assert error.category == "invalid_response"

    async def test_oversized_integer_in_unconsumed_member_is_invalid_response(
        self,
    ) -> None:
        """The integer is in `id`, which the client does not consume, of an
        otherwise valid item: only the decoding can reject it."""
        item = pull_request(1, repository=POOL.full_name, base_branch=BRANCH)
        item["id"] = "OVERSIZED"
        template = json.dumps([item])

        def body(value: str) -> Responder:
            content = template.replace('"OVERSIZED"', value).encode()
            return raw_response(content, headers={"x-total-count": "1"})

        # Control: the same item with an ordinary `id` is accepted.
        (pull,) = await _call(
            _server(_open_page(1), body("100001")),
            "list_pull_requests",
            POOL,
            base_branch=BRANCH,
            state="open",
        )
        assert pull.number == 1
        error = await _failure(
            _server(_open_page(1), body(OVERSIZED_INTEGER)),
            "list_pull_requests",
            POOL,
            base_branch=BRANCH,
            state="open",
        )
        assert error.category == "invalid_response"


@pytest.mark.unit
class TestPackageEntry:
    URL = gitea(
        f"/repos/example-products/EXAMPLE/contents/example-package?ref={COMMIT_SHA256}"
    )

    async def _entry(self, responder: Responder) -> Any:
        return await _call(
            _server(self.URL, responder),
            "get_package_entry",
            CODESTREAM,
            "example-package",
            commit=COMMIT_SHA256,
        )

    async def test_submodule_entry_returns_commit_and_url(self) -> None:
        entry = await self._entry(
            json_response(
                {
                    "type": "submodule",
                    "sha": COMMIT_SHA1,
                    "submodule_git_url": "../../example-pool/example-package",
                }
            )
        )
        assert entry.commit == COMMIT_SHA1
        assert entry.url == "../../example-pool/example-package"

    @pytest.mark.parametrize("entry_type", ["file", "symlink", "dir"])
    async def test_entry_of_other_type_returns_other_entry(
        self, entry_type: str
    ) -> None:
        entry = await self._entry(json_response({"type": entry_type, "sha": "x"}))
        assert entry == OtherEntry(entry_type=entry_type)

    async def test_directory_entry_returns_its_files(self) -> None:
        entry = await self._entry(
            json_response(
                [
                    {
                        "type": "file",
                        "name": "example-package.changes",
                        "path": "example-package/example-package.changes",
                        "sha": COMMIT_SHA256,
                    }
                ]
            )
        )
        assert [item.path for item in entry.files] == [
            "example-package/example-package.changes"
        ]

    async def test_absent_package_entry_returns_none(self) -> None:
        assert await self._entry(json_response({}, status=404)) is None

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"type": None},
            {"type": "submodule", "sha": COMMIT_SHA256},
            {"type": "submodule", "sha": COMMIT_SHA256, "submodule_git_url": ""},
            {"type": "submodule", "sha": COMMIT_SHA256, "submodule_git_url": None},
            {"type": "submodule", "sha": "x", "submodule_git_url": "../../a/b"},
            "string",
            [{"type": "file", "name": "a", "path": "other/a", "sha": COMMIT_SHA256}],
            [{"type": "file", "name": "a", "sha": COMMIT_SHA256}],
        ],
        ids=[
            "no_type",
            "null_type",
            "no_url",
            "empty_url",
            "null_url",
            "invalid_sha",
            "string",
            "path_outside_directory",
            "no_path",
        ],
    )
    async def test_invalid_package_entry_is_invalid_response(self, body: Any) -> None:
        server = _server(self.URL, json_response(body))
        error = await _failure(
            server,
            "get_package_entry",
            CODESTREAM,
            "example-package",
            commit=COMMIT_SHA256,
        )
        assert error.category == "invalid_response"


@pytest.mark.unit
class TestFiles:
    ROOT = gitea(f"/repos/example-pool/example-package/contents?ref={COMMIT_SHA256}")
    DIRECTORY = gitea(
        f"/repos/example-pool/example-package/contents/pkg?ref={COMMIT_SHA256}"
    )

    async def test_root_listing_returns_its_files(self) -> None:
        server = _server(
            self.ROOT,
            json_response(
                [
                    {
                        "type": "file",
                        "name": "a.changes",
                        "path": "a.changes",
                        "sha": COMMIT_SHA1,
                    }
                ]
            ),
        )
        (item,) = await _call(server, "list_files", POOL, commit=COMMIT_SHA256)
        assert (item.type, item.name, item.path, item.sha) == (
            "file",
            "a.changes",
            "a.changes",
            COMMIT_SHA1,
        )

    async def test_directory_listing_returns_paths_below_the_directory(self) -> None:
        server = _server(
            self.DIRECTORY,
            json_response(
                [{"type": "file", "name": "a", "path": "pkg/a", "sha": COMMIT_SHA1}]
            ),
        )
        (item,) = await _call(
            server, "list_files", POOL, commit=COMMIT_SHA256, directory="pkg"
        )
        assert item.path == "pkg/a"

    async def test_listing_http_404_raises_not_found(self) -> None:
        server = _server(self.ROOT, json_response({}, status=404))
        error = await _failure(server, "list_files", POOL, commit=COMMIT_SHA256)
        assert isinstance(error, SuseGitNotFoundError)

    @pytest.mark.parametrize(
        "body",
        [
            {"type": "file"},
            [{"type": "file", "name": "a", "path": "a", "sha": "short"}],
            [{"type": "file", "name": "a", "path": "b", "sha": COMMIT_SHA1}],
            [{"type": "file", "name": "", "path": "", "sha": COMMIT_SHA1}],
            [{"type": "file", "name": "..", "path": "..", "sha": COMMIT_SHA1}],
            [{"type": 1, "name": "a", "path": "a", "sha": COMMIT_SHA1}],
        ],
        ids=["object", "short_sha", "other_path", "empty_name", "dot_dot", "int_type"],
    )
    async def test_invalid_listing_is_invalid_response(self, body: Any) -> None:
        server = _server(self.ROOT, json_response(body))
        error = await _failure(server, "list_files", POOL, commit=COMMIT_SHA256)
        assert error.category == "invalid_response"

    async def test_read_file_returns_bytes_with_nested_path(self) -> None:
        url = gitea(
            f"/repos/example-pool/example-package/raw/pkg/a%2Bb.changes?ref={COMMIT_SHA256}"
        )
        server = _server(url, raw_response(b"\xff raw \x00 bytes"))
        content = await _call(
            server, "read_file", POOL, "pkg/a+b.changes", commit=COMMIT_SHA256
        )
        assert content == b"\xff raw \x00 bytes"

    async def test_read_file_http_404_raises_not_found(self) -> None:
        url = gitea(f"/repos/example-pool/example-package/raw/a?ref={COMMIT_SHA256}")
        server = _server(url, raw_response(status=404))
        error = await _failure(server, "read_file", POOL, "a", commit=COMMIT_SHA256)
        assert isinstance(error, SuseGitNotFoundError)


@pytest.mark.unit
class TestPullRequestValues:
    async def _single(self, **fields: Any) -> Any:
        server = _server(
            PULL_URL,
            json_response(pull_request(12, repository=POOL.full_name, **fields)),
        )
        return await _call(server, "get_pull_request", POOL, 12)

    async def test_open_pull_request_has_no_closed_at(self) -> None:
        pull = await self._single()
        assert pull.state == "open"
        assert pull.closed_at is None
        assert pull.repository == POOL
        assert pull.base_branch == "slfo-1.2"
        assert pull.head_commit == COMMIT_SHA256
        assert pull.merge_base == OTHER_COMMIT

    async def test_closed_pull_request_state_follows_merged(self) -> None:
        merged = await self._single(state="closed", merged=True)
        closed = await self._single(state="closed", merged=False)
        assert merged.state == "merged"
        assert closed.state == "closed"
        assert merged.closed_at == datetime(2026, 12, 11, 8, 0, tzinfo=UTC)

    async def test_open_pull_request_with_a_closed_at_is_open(self) -> None:
        pull = await self._single(closed_at="2026-12-11T09:00:00+01:00")
        assert (pull.state, pull.closed_at) == ("open", None)

    async def test_base_repository_of_255_characters_is_accepted(self) -> None:
        full_name = "a/" + "x" * 253
        server = _server(
            PULL_URL, json_response(pull_request(12, repository=full_name))
        )
        pull = await _call(server, "get_pull_request", POOL, 12)
        assert pull.repository.full_name == full_name
        assert len(full_name) == 255

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("2026-12-10T10:15:00+01:00", datetime(2026, 12, 10, 9, 15, tzinfo=UTC)),
            ("2026-12-10T09:15:00Z", datetime(2026, 12, 10, 9, 15, tzinfo=UTC)),
            (
                "2026-12-10T09:15:00.5-02:00",
                datetime(2026, 12, 10, 11, 15, 0, 500000, tzinfo=UTC),
            ),
        ],
    )
    async def test_times_are_converted_to_utc(
        self, value: str, expected: datetime
    ) -> None:
        pull = await self._single(created_at=value)
        assert pull.created_at == expected
        assert pull.created_at.tzinfo is UTC

    async def test_empty_merge_base_of_a_closed_pull_request_is_none(self) -> None:
        pull = await self._single(state="closed", merged=False, merge_base="")
        assert (pull.state, pull.merge_base) == ("closed", None)

    @pytest.mark.parametrize(
        ("state", "merged"), [("open", False), ("closed", True)], ids=["open", "merged"]
    )
    async def test_empty_merge_base_of_open_or_merged_pull_request_is_invalid(
        self, state: str, merged: bool
    ) -> None:
        server = _server(
            PULL_URL,
            json_response(
                pull_request(
                    12,
                    repository=POOL.full_name,
                    state=state,
                    merged=merged,
                    merge_base="",
                )
            ),
        )
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert error.category == "invalid_response"

    @pytest.mark.parametrize(
        "change",
        [
            {"number": 13},
            {"number": "12"},
            {"number": MAX_INTEGER + 1},
            {"state": "merged"},
            {"merged": "false"},
            {"created_at": "2026-12-10T10:15:00"},
            {"created_at": "2026-12-10 10:15:00+01:00"},
            {"created_at": "2026-13-10T10:15:00+01:00"},
            {"created_at": None},
            {"head": {"sha": None}},
            {"head": None},
            {"merge_base": None},
            {"merge_base": "abc"},
            {
                "base": {
                    "ref": "",
                    "repo": {"full_name": "example-pool/example-package"},
                }
            },
            {"base": {"ref": "x", "repo": {"full_name": "example-package"}}},
            {"base": {"ref": "x", "repo": {"full_name": "a/" + "x" * 254}}},
            {"base": {"ref": "x", "repo": None}},
        ],
        ids=[
            "other_number",
            "string_number",
            "number_too_large",
            "unknown_state",
            "string_merged",
            "no_offset",
            "space_separator",
            "invalid_month",
            "null_created_at",
            "null_head_sha",
            "null_head",
            "null_merge_base",
            "short_merge_base",
            "empty_base_ref",
            "one_segment_repository",
            "repository_too_long",
            "null_base_repository",
        ],
    )
    async def test_invalid_pull_request_value_is_invalid_response(
        self, change: dict[str, Any]
    ) -> None:
        body = {**pull_request(12, repository=POOL.full_name), **change}
        server = _server(PULL_URL, json_response(body))
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert error.category == "invalid_response"

    async def test_closed_without_closed_at_is_invalid(self) -> None:
        body = {
            **pull_request(12, repository=POOL.full_name, state="closed"),
            "closed_at": None,
        }
        server = _server(PULL_URL, json_response(body))
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert error.category == "invalid_response"

    @pytest.mark.parametrize("character", INADMISSIBLE_CHARACTERS)
    async def test_inadmissible_repository_is_invalid(self, character: str) -> None:
        body = pull_request(12, repository=f"example-pool/example{character}package")
        server = _server(PULL_URL, raw_response(json_bytes(body)))
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert error.category == "invalid_response"


@pytest.mark.unit
class TestPullRequestByNumber:
    @pytest.mark.parametrize("status", [404, 301, 302, 307, 308])
    async def test_gone_pull_request_returns_none(self, status: int) -> None:
        server = _server(
            PULL_URL,
            raw_response(
                status=status, headers={"location": gitea("/repos/x/y/pulls/12")}
            ),
        )
        assert await _call(server, "get_pull_request", POOL, 12) is None
        assert server.urls == [PULL_URL]

    async def test_pull_request_http_401_raises_unauthorized(self) -> None:
        server = _server(PULL_URL, raw_response(status=401))
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert isinstance(error, SuseGitUnauthorizedError)


@pytest.mark.unit
class TestLists:
    async def _open(self, server: GitServer) -> Any:
        return await _call(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )

    async def test_open_list_of_several_pages_is_read_to_the_total(self) -> None:
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=70))
        server.add(_open_page(2), json_response(_pulls(range(51, 71)), total=70))
        pulls = await self._open(server)
        assert [pull.number for pull in pulls] == list(range(1, 71))

    async def test_open_list_of_exact_page_multiple_stops_at_the_total(self) -> None:
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=100))
        server.add(_open_page(2), json_response(_pulls(range(51, 101)), total=100))
        pulls = await self._open(server)
        assert len(pulls) == 100
        assert len(server.requests) == 2

    async def test_empty_open_list_returns_no_pull_request(self) -> None:
        server = _server(_open_page(1), json_response([], total=0))
        assert await self._open(server) == ()

    async def test_list_that_ends_before_the_total_is_a_failure(self) -> None:
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=70))
        server.add(_open_page(2), json_response(_pulls(range(51, 70)), total=70))
        server.add(_open_page(3), json_response([], total=70))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_total_that_changes_between_pages_is_a_failure(self) -> None:
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=70))
        server.add(_open_page(2), json_response(_pulls(range(51, 72)), total=71))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_pull_request_that_appears_twice_is_a_failure(self) -> None:
        """An update between two pages moves pull request 50 to the second
        page, while the total stays the same."""
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=70))
        server.add(_open_page(2), json_response(_pulls(range(50, 70)), total=70))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_more_items_than_the_total_is_a_failure(self) -> None:
        server = _server(_open_page(1), json_response(_pulls(range(1, 4)), total=2))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_more_items_than_the_page_limit_is_a_failure(self) -> None:
        server = _server(_open_page(1), json_response(_pulls(range(1, 52)), total=51))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"x-total-count": ""},
            {"x-total-count": "-1"},
            {"x-total-count": "1.0"},
            {"x-total-count": b"\xb2"},
            {"x-total-count": str(MAX_INTEGER + 1)},
        ],
        ids=["missing", "empty", "negative", "decimal", "non_ascii_digit", "too_large"],
    )
    async def test_invalid_total_is_a_failure(self, headers: dict[str, str]) -> None:
        server = _server(_open_page(1), json_response([], headers=headers))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_two_totals_are_a_failure(self) -> None:
        def respond(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=b"[]",
                headers=[("x-total-count", "0"), ("x-total-count", "0")],
                request=request,
            )

        server = _server(_open_page(1), respond)
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_body_that_is_not_a_list_is_a_failure(self) -> None:
        server = _server(_open_page(1), json_response({"items": []}, total=0))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_only_the_first_page_of_closed_pull_requests_is_read(self) -> None:
        server = _server(
            _closed_page(1),
            json_response(
                _pulls(range(1, 51), state="closed", merged=True), total=3836
            ),
        )
        pulls = await _call(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="closed"
        )
        assert len(pulls) == 50
        assert server.urls == [_closed_page(1)]

    async def test_closed_list_with_empty_merge_base_returns_none_merge_base(
        self,
    ) -> None:
        items = [
            pull_request(1, repository=POOL.full_name, state="closed", merged=True),
            pull_request(2, repository=POOL.full_name, state="closed", merge_base=""),
        ]
        server = _server(_closed_page(1), json_response(items, total=2))
        pulls = await _call(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="closed"
        )
        assert [(pull.state, pull.merge_base) for pull in pulls] == [
            ("merged", OTHER_COMMIT),
            ("closed", None),
        ]

    async def test_invalid_item_fails_the_list(self) -> None:
        items = [*_pulls(range(1, 3)), {"number": 3}]
        server = _server(_open_page(1), json_response(items, total=3))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert error.category == "invalid_response"

    async def test_failed_page_fails_the_list(self) -> None:
        server = GitServer()
        server.add(_open_page(1), json_response(_pulls(range(1, 51)), total=70))
        server.add(_open_page(2), json_response({}, status=500))
        error = await _failure(
            server, "list_pull_requests", POOL, base_branch=BRANCH, state="open"
        )
        assert (error.category, error.http_status) == ("http_status", 500)


@pytest.mark.unit
class TestSearch:
    async def _search(
        self, items: list[dict[str, Any]], number: int = 12
    ) -> tuple[int, ...]:
        server = _server(
            _search_page(1, number), json_response(items, total=len(items))
        )
        result: tuple[int, ...] = await _call(
            server,
            "search_codestream_pull_requests",
            CODESTREAM,
            package_repository=POOL,
            package_number=number,
        )
        return result

    async def test_search_candidates_return_only_exact_line_in_codestream(
        self,
    ) -> None:
        items = [
            search_item(
                901,
                repository="example-products/EXAMPLE",
                body="Fictional text\r\nPR: example-pool/example-package!12\r\n",
            ),
            search_item(
                902,
                repository="Example-Products/example",
                body="PR: Example-Pool/Example-Package!12",
            ),
            search_item(
                903,
                repository="example-products/OTHER",
                body="PR: example-pool/example-package!12",
            ),
            search_item(
                904,
                repository="example-products/EXAMPLE",
                body="PR: example-pool/example-package!120",
            ),
            search_item(
                905,
                repository="example-products/EXAMPLE",
                body="PR: example-pool/example-package!1",
            ),
            search_item(
                906,
                repository="example-products/EXAMPLE",
                body="PR: example-pool/example-package!012",
            ),
            search_item(
                907,
                repository="example-products/EXAMPLE",
                body="See PR: example-pool/example-package!12",
            ),
            search_item(
                908,
                repository="example-products/EXAMPLE",
                body="PR: example-pool/other-package!12",
            ),
            search_item(
                909,
                repository="example-products/EXAMPLE",
                body="PR: example-pool/example-package#12",
            ),
            search_item(
                910,
                repository="example-products/EXAMPLE",
                body="  PR: example-pool/example-package!12  ",
            ),
            search_item(911, repository="example-products/EXAMPLE", body=""),
        ]
        assert await self._search(items) == (901, 902, 910)

    async def test_search_of_several_pages_is_read_to_the_total(self) -> None:
        line = "PR: example-pool/example-package!12"
        first = [
            search_item(n, repository="example-products/EXAMPLE", body=line)
            for n in range(1, 51)
        ]
        second = [
            search_item(n, repository="example-products/EXAMPLE", body=line)
            for n in range(51, 53)
        ]
        server = GitServer()
        server.add(_search_page(1), json_response(first, total=52))
        server.add(_search_page(2), json_response(second, total=52))
        result = await _call(
            server,
            "search_codestream_pull_requests",
            CODESTREAM,
            package_repository=POOL,
            package_number=12,
        )
        assert result == tuple(range(1, 53))

    async def test_same_number_in_another_repository_is_not_a_duplicate(
        self,
    ) -> None:
        line = "PR: example-pool/example-package!12"
        items = [
            search_item(1, repository="example-products/OTHER", body=line),
            search_item(1, repository="example-products/EXAMPLE", body=line),
        ]
        assert await self._search(items) == (1,)

    @pytest.mark.parametrize(
        "repository",
        ["example-products/EXAMPLE", "Example-Products/example"],
        ids=["same_letter_case", "other_letter_case"],
    )
    async def test_same_candidate_twice_is_invalid_response(
        self, repository: str
    ) -> None:
        line = "PR: example-pool/example-package!12"
        items = [
            search_item(1, repository="example-products/EXAMPLE", body=line),
            search_item(1, repository=repository, body=line),
        ]
        server = _server(_search_page(1), json_response(items, total=2))
        error = await _failure(
            server,
            "search_codestream_pull_requests",
            CODESTREAM,
            package_repository=POOL,
            package_number=12,
        )
        assert error.category == "invalid_response"

    @pytest.mark.parametrize(
        "item",
        [
            {"number": 1, "body": None, "repository": {"full_name": "a/b"}},
            {"number": 1, "body": "", "repository": {"full_name": "a"}},
            {"number": 1, "body": ""},
            {"number": 0, "body": "", "repository": {"full_name": "a/b"}},
        ],
        ids=["null_body", "one_segment", "no_repository", "zero_number"],
    )
    async def test_invalid_search_item_is_invalid_response(
        self, item: dict[str, Any]
    ) -> None:
        server = _server(_search_page(1), json_response([item], total=1))
        error = await _failure(
            server,
            "search_codestream_pull_requests",
            CODESTREAM,
            package_repository=POOL,
            package_number=12,
        )
        assert error.category == "invalid_response"

    @pytest.mark.parametrize("character", INADMISSIBLE_CHARACTERS)
    async def test_inadmissible_search_repository_is_invalid_response(
        self, character: str
    ) -> None:
        item = search_item(1, repository=f"example-products/EX{character}AMPLE")
        server = _server(
            _search_page(1),
            raw_response(json_bytes([item]), headers={"x-total-count": "1"}),
        )
        error = await _failure(
            server,
            "search_codestream_pull_requests",
            CODESTREAM,
            package_repository=POOL,
            package_number=12,
        )
        assert error.category == "invalid_response"


@pytest.mark.unit
class TestNamedRepositories:
    """The repositories of the `PR:` lines of a pull request body, which
    the event path consumes; the grammar is the one of the search."""

    def test_each_pr_line_names_its_repository_in_order(self) -> None:
        body = (
            "Fictional update.\n\nPR: pool/example-package!27\n"
            "PR: pool/example-library!3"
        )

        assert named_pull_request_repositories(body) == (
            GitRepository("pool", "example-package"),
            GitRepository("pool", "example-library"),
        )

    def test_surrounding_whitespace_and_crlf_line_ends_are_accepted(self) -> None:
        body = "first line\r\n  PR: pool/example-package!27\t \r\nlast"

        assert named_pull_request_repositories(body) == (
            GitRepository("pool", "example-package"),
        )

    def test_repeated_repository_is_named_once_in_its_first_letter_case(
        self,
    ) -> None:
        body = "PR: pool/Example-Package!1\nPR: pool/example-package!2"

        assert named_pull_request_repositories(body) == (
            GitRepository("pool", "Example-Package"),
        )

    @pytest.mark.parametrize(
        "line",
        [
            "Fixes: PR: pool/example-package!27",
            "PR:pool/example-package!27",
            "PR:  pool/example-package!27",
            "pr: pool/example-package!27",
            "PR: pool/example-package!027",
            "PR: pool/example-package!0",
            "PR: pool/example-package!",
            "PR: pool/example-package!27 trailing",
            "PR: pool/example-package#27",
        ],
    )
    def test_line_that_is_not_exactly_a_pr_line_names_nothing(self, line: str) -> None:
        assert named_pull_request_repositories(line) == ()

    @pytest.mark.parametrize(
        "repository",
        [
            "example-package",
            "pool/sub/example-package",
            "/example-package",
            "pool/",
            "pool/..",
            "./example-package",
            "pool/example package",
            "pool/exämple",
            "pool/example\x00package",
            "pool/example\ud800package",
            f"pool/{'a' * 251}",
        ],
    )
    def test_pr_line_with_an_invalid_repository_is_ignored(
        self, repository: str
    ) -> None:
        body = f"PR: {repository}!27\nPR: pool/example-package!27"

        assert named_pull_request_repositories(body) == (
            GitRepository("pool", "example-package"),
        )

    def test_empty_body_names_nothing(self) -> None:
        assert named_pull_request_repositories("") == ()


@pytest.mark.unit
class TestPrivacy:
    async def test_errors_carry_no_url_body_or_token(self) -> None:
        body = json.dumps(
            {"message": "fictional-person@example.invalid", "url": BRANCH_URL}
        ).encode()
        for status in (401, 404, 500):
            server = _server(BRANCH_URL, raw_response(body, status=status))
            error = await _failure(server, "get_branch_commit", CODESTREAM, BRANCH)
            rendered = f"{error!s} {error!r} {error.args!r}"
            assert TEST_TOKEN not in rendered
            assert "example.invalid" not in rendered
            assert API_URL not in rendered
            assert error.__cause__ is None

    async def test_invalid_response_does_not_chain_the_validation_error(self) -> None:
        body = pull_request(12, repository=POOL.full_name)
        body["merge_base"] = "fictional-person@example.invalid"
        server = _server(PULL_URL, json_response(body))
        error = await _failure(server, "get_pull_request", POOL, 12)
        assert error.__cause__ is None
        assert error.__suppress_context__
        assert "example.invalid" not in repr(error)
