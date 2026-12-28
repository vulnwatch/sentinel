"""Contract tests of the src.suse.de client against sanitized live fixtures.

docs/features/packages/git-track-release-detection.md (External Contract)
lists the consumed operations and fields; every operation is served here
from a response captured live on 2026-12-28 (Gitea 28.5.0), at the exact
request URL that the live capture used, so the tests also prove that the
client builds that URL. Provenance and sanitization are described in
`tests/support/suse_git.py`.

Not observable live, and therefore covered only by the unit tests: the
responses for a renamed repository and for a deleted pull request.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from app.services.packages.git_package_sources import (
    PackageLocation,
    changelog_files,
    locate_package,
    parse_entries,
)
from app.services.packages.suse_git_client import (
    DirectoryEntry,
    GitRepository,
    SubmoduleEntry,
    SuseGitClient,
    SuseGitUnauthorizedError,
)
from tests.support.suse_git import (
    FIXTURE_DIR,
    TEST_TOKEN,
    GitServer,
    gitea,
    json_response,
    load_changelog,
    load_fixture,
    load_manifest,
    raw_response,
)

MANIFEST = load_manifest()
RESPONSES: dict[str, dict[str, Any]] = MANIFEST["responses"]
SLFO = GitRepository("products", "SLFO")
CURL = GitRepository("pool", "curl")


def _serve(server: GitServer, name: str, body: Any | None = None) -> str:
    """Register fixture `name` at its live request path; return its URL."""
    entry = RESPONSES[name]
    url = gitea(entry["path"])
    content = (FIXTURE_DIR / f"{name}.json").read_bytes() if body is None else body
    server.add(
        url,
        raw_response(
            content,
            status=entry["status"],
            headers={
                "content-type": entry["content_type"],
                **(
                    {"x-total-count": entry["x_total_count"]}
                    if "x_total_count" in entry
                    else {}
                ),
            },
        ),
    )
    return url


def _ref(name: str) -> str:
    match = re.search(r"ref=([0-9a-f]+)", RESPONSES[name]["path"])
    assert match is not None
    return match[1]


@pytest.mark.unit
class TestBranch:
    @pytest.mark.parametrize(
        ("name", "repository", "branch", "length"),
        [
            ("branch_sha256", SLFO, "slfo-1.2", 64),
            ("branch_sha1", GitRepository("products", "SUSE_ALP_Standard"), "1.0", 40),
        ],
        ids=["sha256", "sha1"],
    )
    async def test_branch_of_sha256_or_sha1_repository_returns_its_commit(
        self, name: str, repository: GitRepository, branch: str, length: int
    ) -> None:
        server = GitServer()
        _serve(server, name)
        async with server.client() as http:
            commit = await SuseGitClient(http, token=TEST_TOKEN).get_branch_commit(
                repository, branch
            )
        assert commit == load_fixture(name)["commit"]["id"]
        assert len(commit) == length


@pytest.mark.unit
class TestPackageEntry:
    @pytest.mark.parametrize(
        ("name", "package", "expected"),
        [
            ("entry_submodule", "curl", "pool/curl"),
            ("entry_submodule_renamed", "libxml++", "pool/libxml__"),
        ],
        ids=["submodule", "renamed_repository"],
    )
    async def test_submodule_in_sha256_codestream_locates_package_repository(
        self, name: str, package: str, expected: str
    ) -> None:
        server = GitServer()
        _serve(server, name)
        commit = _ref(name)
        async with server.client() as http:
            entry = await SuseGitClient(http, token=TEST_TOKEN).get_package_entry(
                SLFO, package, commit=commit
            )
        assert isinstance(entry, SubmoduleEntry)
        assert entry.commit == load_fixture(name)["sha"]
        location = locate_package(
            SLFO, commit=commit, package_name=package, entry=entry
        )
        assert isinstance(location, PackageLocation)
        assert location.repository.full_name == expected
        assert location.commit == entry.commit
        assert location.directory is None

    async def test_submodule_in_sha1_codestream_locates_package_repository(
        self,
    ) -> None:
        server = GitServer()
        _serve(server, "entry_submodule_sha1")
        alp = GitRepository("products", "SUSE_ALP_Standard")
        commit = _ref("entry_submodule_sha1")
        async with server.client() as http:
            entry = await SuseGitClient(http, token=TEST_TOKEN).get_package_entry(
                alp, "curl", commit=commit
            )
        assert isinstance(entry, SubmoduleEntry)
        assert len(entry.commit) == 40
        location = locate_package(alp, commit=commit, package_name="curl", entry=entry)
        assert isinstance(location, PackageLocation)
        assert location.repository.full_name == "ALP-pool/curl"

    async def test_directory_entry_locates_package_in_codestream(self) -> None:
        server = GitServer()
        _serve(server, "entry_directory")
        repository = GitRepository("products", "MultiLinuxManagerTools-SL-Micro")
        package = "golang-github-prometheus-node_exporter"
        commit = _ref("entry_directory")
        async with server.client() as http:
            entry = await SuseGitClient(http, token=TEST_TOKEN).get_package_entry(
                repository, package, commit=commit
            )
        assert isinstance(entry, DirectoryEntry)
        assert len(entry.files) == len(load_fixture("entry_directory"))
        location = locate_package(
            repository, commit=commit, package_name=package, entry=entry
        )
        assert isinstance(location, PackageLocation)
        assert location.repository == repository
        assert location.commit == commit
        assert location.directory == package
        changes = changelog_files(entry.files)
        assert [item.path for item in changes] == [f"{package}/{package}.changes"]

    async def test_absent_package_is_none(self) -> None:
        assert RESPONSES["entry_absent"]["status"] == 404
        server = GitServer()
        commit = _ref("entry_submodule")
        server.add(
            gitea(f"/repos/products/SLFO/contents/absent-package?ref={commit}"),
            json_response({"message": "fictional"}, status=404),
        )
        async with server.client() as http:
            entry = await SuseGitClient(http, token=TEST_TOKEN).get_package_entry(
                SLFO, "absent-package", commit=commit
            )
        assert entry is None


@pytest.mark.unit
class TestPackageFiles:
    async def test_listing_of_package_repository_selects_its_changelog(self) -> None:
        server = GitServer()
        _serve(server, "files_submodule")
        async with server.client() as http:
            files = await SuseGitClient(http, token=TEST_TOKEN).list_files(
                CURL, commit=_ref("files_submodule")
            )
        assert len(files) == len(load_fixture("files_submodule"))
        assert [item.path for item in changelog_files(files)] == ["curl.changes"]

    async def test_kernel_changelog_under_twelve_names_is_read_once(self) -> None:
        server = GitServer()
        _serve(server, "files_kernel_source")
        async with server.client() as http:
            files = await SuseGitClient(http, token=TEST_TOKEN).list_files(
                GitRepository("pool", "kernel-source"),
                commit=_ref("files_kernel_source"),
            )
        assert sum(1 for item in files if item.name.endswith(".changes")) == 12
        assert len(changelog_files(files)) == 1


@pytest.mark.unit
class TestChangelogFile:
    async def test_raw_file_is_returned_as_served(self) -> None:
        entry = RESPONSES["raw_changelog"]
        assert entry["status"] == 200
        assert entry["content_type"].startswith("text/plain")
        commit = _ref("files_submodule")
        server = GitServer()
        server.add(
            gitea(f"/repos/pool/curl/raw/curl.changes?ref={commit}"),
            raw_response(load_changelog(), headers={"content-type": "text/plain"}),
        )
        async with server.client() as http:
            content = await SuseGitClient(http, token=TEST_TOKEN).read_file(
                CURL, "curl.changes", commit=commit
            )
        assert content == load_changelog()
        assert server.requests[0].headers["accept"] == "*/*"

    def test_live_format_matches_the_fictional_changelog(self) -> None:
        live = MANIFEST["changelog_format"]
        assert live["starts_with_separator"] is True
        assert all(length >= 60 for length in live["separator_lengths"])
        fictional = load_changelog()
        assert fictional.startswith(b"-" * live["separator_lengths"][0] + b"\n")
        entries = parse_entries([fictional])
        assert len(entries) == 4
        assert all(re.match(r"\w{3} \w{3} [ \d]\d ", entry) for entry in entries)


@pytest.mark.unit
class TestPullRequestLists:
    async def test_closed_list_of_package_repository_returns_consumed_fields(
        self,
    ) -> None:
        server = GitServer()
        _serve(server, "pulls_closed")
        async with server.client() as http:
            pulls = await SuseGitClient(http, token=TEST_TOKEN).list_pull_requests(
                CURL, base_branch="slfo-1.2", state="closed"
            )
        raw = load_fixture("pulls_closed")
        assert len(pulls) == len(raw) == int(RESPONSES["pulls_closed"]["x_total_count"])
        for pull, item in zip(pulls, raw, strict=True):
            assert pull.number == item["number"]
            assert pull.state == ("merged" if item["merged"] else "closed")
            assert pull.repository == CURL
            assert pull.base_branch == "slfo-1.2"
            assert pull.head_commit == item["head"]["sha"]
            assert pull.merge_base == item["merge_base"]
            assert pull.created_at == datetime.fromisoformat(item["created_at"])
            assert pull.created_at.tzinfo is UTC
            assert pull.closed_at is not None
            assert pull.closed_at.tzinfo is UTC
        assert {pull.state for pull in pulls} == {"merged", "closed"}

    async def test_open_list_of_directory_codestream_returns_open_pull_requests(
        self,
    ) -> None:
        server = GitServer()
        _serve(server, "pulls_open")
        repository = GitRepository("products", "MultiLinuxManagerTools-SL-Micro")
        async with server.client() as http:
            pulls = await SuseGitClient(http, token=TEST_TOKEN).list_pull_requests(
                repository, base_branch="6", state="open"
            )
        assert len(pulls) == 2
        assert all(pull.state == "open" and pull.closed_at is None for pull in pulls)
        assert all(pull.repository == repository for pull in pulls)

    async def test_empty_open_list_returns_no_pull_request(self) -> None:
        assert RESPONSES["pulls_open_empty"]["x_total_count"] == "0"
        server = GitServer()
        _serve(server, "pulls_open_empty")
        async with server.client() as http:
            pulls = await SuseGitClient(http, token=TEST_TOKEN).list_pull_requests(
                CURL, base_branch="slfo-1.2", state="open"
            )
        assert pulls == ()


@pytest.mark.unit
class TestPullRequest:
    async def test_merged_pull_request_by_number_is_merged(self) -> None:
        server = GitServer()
        _serve(server, "pull_merged")
        raw = load_fixture("pull_merged")
        async with server.client() as http:
            pull = await SuseGitClient(http, token=TEST_TOKEN).get_pull_request(
                CURL, raw["number"]
            )
        assert pull is not None
        assert pull.state == "merged"
        assert pull.number == raw["number"]
        assert pull.closed_at == datetime.fromisoformat(raw["closed_at"])

    async def test_closed_pull_request_with_empty_merge_base_has_none(self) -> None:
        name = "pull_closed_empty_merge_base"
        assert RESPONSES[name]["path"] == "/repos/pool/kernel-source/pulls/83"
        raw = load_fixture(name)
        assert raw["merge_base"] == ""
        assert (raw["state"], raw["merged"]) == ("closed", False)
        server = GitServer()
        _serve(server, name)
        async with server.client() as http:
            pull = await SuseGitClient(http, token=TEST_TOKEN).get_pull_request(
                GitRepository("pool", "kernel-source"), raw["number"]
            )
        assert pull is not None
        assert pull.number == 83
        assert pull.state == "closed"
        assert pull.merge_base is None
        assert pull.head_commit == raw["head"]["sha"]
        assert pull.base_branch == raw["base"]["ref"]
        assert pull.closed_at == datetime.fromisoformat(raw["closed_at"])

    async def test_absent_pull_request_is_none(self) -> None:
        assert RESPONSES["pull_absent"]["status"] == 404
        server = GitServer()
        server.add(
            gitea("/repos/pool/curl/pulls/999999"),
            json_response({"message": "fictional"}, status=404),
        )
        async with server.client() as http:
            pull = await SuseGitClient(http, token=TEST_TOKEN).get_pull_request(
                CURL, 999999
            )
        assert pull is None


@pytest.mark.unit
class TestCodestreamSearch:
    async def test_search_for_package_pull_request_finds_codestream_ones(
        self,
    ) -> None:
        line = MANIFEST["search_line"]
        number = int(line.rpartition("!")[2])
        server = GitServer()
        _serve(server, "search")
        async with server.client() as http:
            found = await SuseGitClient(
                http, token=TEST_TOKEN
            ).search_codestream_pull_requests(
                SLFO, package_repository=CURL, package_number=number
            )
        assert found == tuple(item["number"] for item in load_fixture("search"))
        assert len(found) == int(RESPONSES["search"]["x_total_count"])


@pytest.mark.unit
class TestAuthentication:
    def test_live_invalid_and_missing_token_statuses_are_401_and_403(self) -> None:
        assert RESPONSES["unauthorized"]["status"] == 401
        assert RESPONSES["anonymous"]["status"] == 403

    async def test_invalid_token_is_unauthorized(self) -> None:
        server = GitServer()
        server.add(
            gitea("/repos/products/SLFO/branches/slfo-1.2"),
            json_response({"message": "fictional"}, status=401),
        )
        async with server.client() as http:
            with pytest.raises(SuseGitUnauthorizedError):
                await SuseGitClient(http, token=TEST_TOKEN).get_branch_commit(
                    SLFO, "slfo-1.2"
                )


ORGANIZATIONS = ("pool", "products")
"""The organizations whose user objects the fixtures keep as served."""


def _objects(node: Any) -> Iterator[dict[str, Any]]:
    """Every JSON object in `node`, depth first."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from _objects(value)


def _response_fixtures() -> list[tuple[str, Any]]:
    return [
        (path.name, json.loads(path.read_text(encoding="utf-8")))
        for path in sorted(FIXTURE_DIR.glob("*.json"))
        if path.name != "responses.json"
    ]


@pytest.mark.unit
class TestSanitization:
    def test_user_full_names_are_empty_or_fictional(self) -> None:
        users = 0
        for name, body in _response_fixtures():
            for node in _objects(body):
                if "login" not in node:
                    continue
                users += 1
                login = node["login"]
                if login in ORGANIZATIONS:
                    assert node["full_name"] == "", name
                else:
                    assert login.startswith("fictional-user-"), name
                    assert node["full_name"] in ("", login), name
        assert users > 0

    def test_pull_request_head_branches_are_fictional(self) -> None:
        heads = 0
        for name, body in _response_fixtures():
            for node in _objects(body):
                if "head" not in node or "merge_base" not in node:
                    continue
                heads += 1
                assert node["head"]["ref"] == "fictional-branch", name
                assert node["head"]["label"] == "fictional-branch", name
        assert heads > 0

    def test_fixtures_retain_no_personal_identifier(self) -> None:
        for path in sorted(FIXTURE_DIR.glob("*.json")):
            text = path.read_text(encoding="utf-8")
            for email in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+", text):
                assert email.endswith(("@example.invalid", "@src.suse.de")), path
            for login in re.findall(r'"(?:login|username)": "([^"]*)"', text):
                assert login in ("", "pool", "products") or login.startswith(
                    "fictional-user-"
                ), path

    def test_titles_bodies_and_messages_are_fictional(self) -> None:
        for path in sorted(FIXTURE_DIR.glob("*.json")):
            if path.name == "responses.json":
                continue

            def walk(node: Any) -> None:
                if isinstance(node, dict):
                    for key, value in node.items():
                        if key == "title" and isinstance(value, str):
                            assert value == "Fictional pull request title"
                        elif key in ("body", "message") and isinstance(value, str):
                            assert value.startswith("Fictional")
                        else:
                            walk(value)
                elif isinstance(node, list):
                    for value in node:
                        walk(value)

            walk(json.loads(path.read_text(encoding="utf-8")))

    def test_changelog_fixture_has_only_fictional_addresses(self) -> None:
        text = load_changelog().decode("utf-8", errors="replace")
        for email in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+", text):
            assert email.endswith("@example.invalid")
        assert "Fictional" in text
