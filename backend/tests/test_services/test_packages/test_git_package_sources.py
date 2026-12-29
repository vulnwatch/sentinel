"""Unit tests of the package location and the changelog entries.

docs/features/packages/git-track-release-detection.md: Sources of a Track
(Package Location, Changelog Entries, Source Results), Security and
Privacy, and Testing Requirements 2 (no request to another host, with or
without the token), 3 (package location), 4 (entries), and 17 (no
changelog text in representations).
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.config import settings
from app.services.packages.git_package_sources import (
    Changelog,
    PackageLocation,
    PackageUnobservable,
    changelog_files,
    find_package,
    locate_package,
    parse_entries,
    read_changelog,
    read_package_changelog,
    resolve_submodule_url,
)
from app.services.packages.smelt_codestream_location import (
    CodestreamLocation,
    fetch_codestream_location,
)
from app.services.packages.suse_git_client import (
    DirectoryEntry,
    GitRepository,
    OtherEntry,
    RepositoryFile,
    SubmoduleEntry,
    SuseGitClient,
    SuseGitError,
    SuseGitNotFoundError,
)
from tests.support.suse_git import (
    COMMIT_SHA1,
    COMMIT_SHA256,
    OTHER_COMMIT,
    REJECTED_URLS,
    SMELT_TEST_API_URL,
    TEST_TOKEN,
    GitServer,
    gitea,
    json_response,
    load_changelog,
    raw_response,
    smelt,
)

SLFO = GitRepository("products", "SLFO")
SEPARATOR = b"-" * 67 + b"\n"


@pytest.fixture(autouse=True)
def _smelt_api_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)


def _file(
    name: str, sha: str, *, path: str | None = None, kind: str = "file"
) -> RepositoryFile:
    return RepositoryFile(type=kind, name=name, path=path or name, sha=sha)


REJECTED_SUBMODULE_URLS = [
    pytest.param("../../../pool/curl", id="above_origin"),
    pytest.param("../pool/curl", id="three_segments"),
    pytest.param("./curl", id="inside_codestream"),
    pytest.param("../../curl", id="one_segment"),
    pytest.param("../../pool/curl/", id="trailing_slash"),
    pytest.param("../../pool/../curl", id="inner_dot_dot"),
    pytest.param("../../pool/.git", id="only_suffix"),
    pytest.param("pool/curl", id="bare_path"),
    pytest.param("/pool/curl", id="absolute_path"),
    pytest.param("http://src.suse.de/pool/curl", id="http_scheme"),
    pytest.param("https://other.example.test/pool/curl", id="other_host"),
    pytest.param("https://SRC.SUSE.DE/pool/curl", id="upper_host"),
    pytest.param("https://src.suse.de:443/pool/curl", id="port"),
    pytest.param("https://user@src.suse.de/pool/curl", id="user_info"),
    pytest.param("https://src.suse.de/pool/curl?x=1", id="query"),
    pytest.param("https://src.suse.de/pool/curl#x", id="fragment"),
    pytest.param("https://src.suse.de/curl", id="absolute_one_segment"),
    pytest.param("https://src.suse.de/pool/curl/x", id="absolute_three_segments"),
    pytest.param("gitea@src.suse.de:pool/curl.git", id="scp_form"),
    pytest.param("ssh://gitea@src.suse.de/pool/curl.git", id="ssh"),
    pytest.param("../../pool/cu rl", id="space"),
    pytest.param("../../pool/lib%2B%2B", id="percent"),
]


@pytest.mark.unit
class TestSubmoduleAddress:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("../../pool/curl", "pool/curl"),
            ("../../pool/libxml__", "pool/libxml__"),
            ("../../ALP-pool/curl", "ALP-pool/curl"),
            ("../../pool/curl.git", "pool/curl"),
            ("./../../pool/curl", "pool/curl"),
            ("../other", "products/other"),
            ("https://src.suse.de/pool/curl", "pool/curl"),
            ("https://src.suse.de/pool/curl.git", "pool/curl"),
        ],
    )
    def test_accepted_address_resolves_to_repository(
        self, url: str, expected: str
    ) -> None:
        repository = resolve_submodule_url(SLFO, url)
        assert repository is not None
        assert repository.full_name == expected

    @pytest.mark.parametrize("url", [*REJECTED_SUBMODULE_URLS, ""])
    def test_address_of_other_form_returns_none(self, url: str) -> None:
        assert resolve_submodule_url(SLFO, url) is None


@pytest.mark.unit
class TestLocatePackage:
    def test_submodule_entry_locates_package_repository_root(self) -> None:
        location = locate_package(
            SLFO,
            commit=COMMIT_SHA256,
            package_name="libxml++",
            entry=SubmoduleEntry(commit=COMMIT_SHA1, url="../../pool/libxml__"),
        )
        assert location == PackageLocation(
            repository=GitRepository("pool", "libxml__"),
            commit=COMMIT_SHA1,
            directory=None,
        )

    def test_directory_entry_locates_package_directory_in_codestream(self) -> None:
        files = (_file("a.changes", COMMIT_SHA1, path="pkg/a.changes"),)
        location = locate_package(
            SLFO, commit=COMMIT_SHA256, package_name="pkg", entry=DirectoryEntry(files)
        )
        assert location == PackageLocation(
            repository=SLFO, commit=COMMIT_SHA256, directory="pkg", files=files
        )

    def test_absent_entry_is_package_absent(self) -> None:
        assert locate_package(
            SLFO, commit=COMMIT_SHA256, package_name="pkg", entry=None
        ) == PackageUnobservable(reason="package_absent")

    @pytest.mark.parametrize("entry_type", ["file", "symlink"])
    def test_other_entry_type_is_unsupported_repository(self, entry_type: str) -> None:
        assert locate_package(
            SLFO, commit=COMMIT_SHA256, package_name="pkg", entry=OtherEntry(entry_type)
        ) == PackageUnobservable(reason="unsupported_repository")

    def test_rejected_submodule_address_is_unsupported_repository(self) -> None:
        entry = SubmoduleEntry(commit=COMMIT_SHA1, url="https://other.example.test/a/b")
        assert locate_package(
            SLFO, commit=COMMIT_SHA256, package_name="pkg", entry=entry
        ) == PackageUnobservable(reason="unsupported_repository")


@pytest.mark.unit
class TestChangelogFiles:
    def test_selects_changes_files_once_per_content(self) -> None:
        files = [
            _file("kernel-default.changes", COMMIT_SHA256),
            _file("kernel-source.changes", COMMIT_SHA256),
            _file("other.changes", OTHER_COMMIT),
            _file("kernel.spec", COMMIT_SHA1),
            _file("link.changes", COMMIT_SHA1, kind="symlink"),
            _file("dir.changes", COMMIT_SHA1, kind="dir"),
            _file("changes", COMMIT_SHA1),
        ]
        assert [item.name for item in changelog_files(files)] == [
            "kernel-default.changes",
            "other.changes",
        ]

    def test_listing_without_changes_file_selects_nothing(self) -> None:
        assert changelog_files([_file("x.spec", COMMIT_SHA1)]) == ()


@pytest.mark.unit
class TestEntries:
    def test_fixture_changelog_counts_entries_per_cve(self) -> None:
        changelog = Changelog(entries=parse_entries([load_changelog()]))
        assert len(changelog.entries) == 4
        assert changelog.entry_count("CVE-2026-0001") == 2
        assert changelog.entry_count("CVE-2026-0002") == 1
        assert changelog.entry_count("CVE-2026-00011") == 1
        assert changelog.entry_count("CVE-2026-0003") == 0

    def test_not_valid_utf8_is_replaced(self) -> None:
        entries = parse_entries([load_changelog()])
        assert any("caf\ufffd" in entry for entry in entries)

    def test_separator_of_60_hyphens_splits_and_59_does_not(self) -> None:
        content = (
            b"-" * 60
            + b"\nfirst CVE-2026-1000\n"
            + b"-" * 59
            + b"\nstill first\n"
            + b"-" * 60
            + b"  \nsecond CVE-2026-1000\n"
        )
        entries = parse_entries([content])
        assert entries == {
            "first CVE-2026-1000\n" + "-" * 59 + "\nstill first",
            "second CVE-2026-1000",
        }

    def test_equal_entries_count_once_across_files(self) -> None:
        first = SEPARATOR + b"entry CVE-2026-1000\n" + SEPARATOR + b"other\n"
        second = (
            SEPARATOR
            + b"\n  entry CVE-2026-1000  \n\n"
            + SEPARATOR
            + b"third CVE-2026-1000\n"
        )
        changelog = Changelog(entries=parse_entries([first, second]))
        assert changelog.entry_count("CVE-2026-1000") == 2
        assert len(changelog.entries) == 3

    def test_text_before_first_separator_with_crlf_is_an_entry(self) -> None:
        content = b"preamble CVE-2026-1000\r\n" + b"-" * 60 + b"\r\nentry\r\n"
        assert parse_entries([content]) == {"preamble CVE-2026-1000", "entry"}

    def test_empty_entries_are_skipped(self) -> None:
        assert (
            parse_entries([SEPARATOR + SEPARATOR + b"\n \n" + SEPARATOR, b""]) == set()
        )

    @pytest.mark.parametrize(
        ("text", "count"),
        [
            ("Fix CVE-2026-1000.", 1),
            ("Fix CVE-2026-1000 and CVE-2026-1000 again", 1),
            ("(CVE-2026-1000)", 1),
            ("CVE-2026-10001", 0),
            ("CVE-2026-100", 0),
            ("cve-2026-1000", 0),
            ("Cve-2026-1000", 0),
            ("CVE-2026-1000a", 1),
            ("XCVE-2026-1000", 1),
        ],
    )
    def test_entry_names_cve_only_as_canonical_id_without_next_digit(
        self, text: str, count: int
    ) -> None:
        changelog = Changelog(entries=parse_entries([SEPARATOR + text.encode()]))
        assert changelog.entry_count("CVE-2026-1000") == count

    @pytest.mark.parametrize(
        "cve_id",
        ["", "cve-2026-1000", "CVE-2026-100", "CVE-26-1000", "CVE-2026-1000 ", ".*"],
    )
    def test_invalid_cve_id_raises(self, cve_id: str) -> None:
        with pytest.raises(ValueError, match="not a canonical CVE ID"):
            Changelog(entries=frozenset()).entry_count(cve_id)

    def test_representation_has_no_changelog_text(self) -> None:
        changelog = Changelog(entries=parse_entries([load_changelog()]))
        assert "Fictional" not in repr(changelog)
        assert "example.invalid" not in repr(changelog)
        assert repr(changelog) == "Changelog(<4 entries>)"


_TRICKY_ENTRIES: list[bytes] = [
    b"prefix CVE-2026-1000 and its extension CVE-2026-10001",
    b"only the extension CVE-2026-10002",
    b"followed by a letter CVE-2026-1003a",
    b"inside a longer token XCVE-2026-1004Y/suffix",
    b"lower case cve-2026-1005 and mixed Cve-2026-1005",
    b"twice CVE-2026-1006, again CVE-2026-1006",
    b"several CVE-2026-1000 CVE-2026-1006 (CVE-2026-1007).",
    b"equal entry CVE-2026-1008",
    b"not valid UTF-8 caf\xe9 CVE-2026-1009 \xff\xfe",
    b"no CVE at all, a short CVE-2026-100 and CVE-26-1010",
]
"""Entries that each test one way an ID can be found or missed;
`_tricky_changelog()` adds a second copy of the equal entry, which counts
once."""

_CANDIDATE_IDS = [
    "CVE-2026-1000",
    "CVE-2026-10001",
    "CVE-2026-10002",
    "CVE-2026-1001",
    "CVE-2026-1003",
    "CVE-2026-1004",
    "CVE-2026-1005",
    "CVE-2026-1006",
    "CVE-2026-1007",
    "CVE-2026-1008",
    "CVE-2026-1009",
    "CVE-2026-1010",
    "CVE-2026-0100",
]
"""Every ID that an entry above names or nearly names."""


def _tricky_changelog() -> Changelog:
    content = b"".join(SEPARATOR + entry + b"\n" for entry in _TRICKY_ENTRIES)
    duplicate = SEPARATOR + b"  equal entry CVE-2026-1008  \n"
    return Changelog(entries=parse_entries([content, duplicate]))


@pytest.mark.unit
class TestEntryCounts:
    """`Changelog.entry_counts()` equals `entry_count()` for every
    canonical ID (Changelog Entries: an entry names a CVE when it contains
    the canonical ID in upper case not followed by another digit; equal
    entries count once)."""

    def test_counts_are_the_entry_count_of_every_named_id(self) -> None:
        assert _tricky_changelog().entry_counts() == {
            "CVE-2026-1000": 2,
            "CVE-2026-10001": 1,
            "CVE-2026-10002": 1,
            "CVE-2026-1003": 1,
            "CVE-2026-1004": 1,
            "CVE-2026-1006": 2,
            "CVE-2026-1007": 1,
            "CVE-2026-1008": 1,
            "CVE-2026-1009": 1,
        }

    @pytest.mark.parametrize("cve_id", _CANDIDATE_IDS)
    def test_count_equals_entry_count(self, cve_id: str) -> None:
        changelog = _tricky_changelog()

        assert changelog.entry_counts().get(cve_id, 0) == changelog.entry_count(cve_id)

    def test_every_key_is_a_canonical_id_with_its_entry_count(self) -> None:
        changelog = _tricky_changelog()

        for cve_id, count in changelog.entry_counts().items():
            assert changelog.entry_count(cve_id) == count

    def test_id_absent_from_every_entry_is_not_a_key(self) -> None:
        counts = _tricky_changelog().entry_counts()

        for cve_id in ("CVE-2026-1001", "CVE-2026-1005", "CVE-2026-1010"):
            assert cve_id not in counts

    def test_fixture_changelog_matches_entry_count(self) -> None:
        changelog = Changelog(entries=parse_entries([load_changelog()]))
        counts = changelog.entry_counts()

        assert counts["CVE-2026-0001"] == changelog.entry_count("CVE-2026-0001") == 2
        assert counts["CVE-2026-0002"] == changelog.entry_count("CVE-2026-0002") == 1
        assert counts["CVE-2026-00011"] == changelog.entry_count("CVE-2026-00011") == 1
        assert "CVE-2026-0003" not in counts

    def test_empty_changelog_has_no_counts(self) -> None:
        assert Changelog(entries=frozenset()).entry_counts() == {}
        assert Changelog(entries=parse_entries([SEPARATOR])).entry_counts() == {}


@pytest.mark.unit
class TestReadChangelog:
    REPOSITORY = GitRepository("pool", "kernel-source")
    LISTING = gitea(f"/repos/pool/kernel-source/contents?ref={COMMIT_SHA256}")

    def _raw(self, name: str) -> str:
        return gitea(f"/repos/pool/kernel-source/raw/{name}?ref={COMMIT_SHA256}")

    async def test_equal_files_are_read_once(self) -> None:
        server = GitServer()
        listing = [
            {
                "type": "file",
                "name": f"kernel-{flavor}.changes",
                "path": f"kernel-{flavor}.changes",
                "sha": COMMIT_SHA1,
            }
            for flavor in ("default", "source", "rt")
        ] + [
            {
                "type": "file",
                "name": "other.changes",
                "path": "other.changes",
                "sha": OTHER_COMMIT,
            }
        ]
        server.add(self.LISTING, json_response(listing))
        server.add(
            self._raw("kernel-default.changes"),
            raw_response(SEPARATOR + b"a CVE-2026-1000\n"),
        )
        server.add(
            self._raw("other.changes"), raw_response(SEPARATOR + b"b CVE-2026-1000\n")
        )
        async with server.client() as http:
            changelog = await read_changelog(
                SuseGitClient(http, token=TEST_TOKEN),
                self.REPOSITORY,
                commit=COMMIT_SHA256,
                directory=None,
            )
        assert changelog is not None
        assert changelog.entry_count("CVE-2026-1000") == 2
        assert server.urls == [
            self.LISTING,
            self._raw("kernel-default.changes"),
            self._raw("other.changes"),
        ]

    async def test_no_changes_file_is_none(self) -> None:
        server = GitServer()
        server.add(
            self.LISTING,
            json_response(
                [
                    {
                        "type": "file",
                        "name": "a.spec",
                        "path": "a.spec",
                        "sha": COMMIT_SHA1,
                    }
                ]
            ),
        )
        async with server.client() as http:
            changelog = await read_changelog(
                SuseGitClient(http, token=TEST_TOKEN),
                self.REPOSITORY,
                commit=COMMIT_SHA256,
                directory=None,
            )
        assert changelog is None

    async def test_known_directory_listing_is_not_read_again(self) -> None:
        server = GitServer()
        url = gitea(f"/repos/products/SLFO/raw/pkg/pkg.changes?ref={COMMIT_SHA256}")
        server.add(url, raw_response(SEPARATOR + b"CVE-2026-1000\n"))
        location = PackageLocation(
            repository=SLFO,
            commit=COMMIT_SHA256,
            directory="pkg",
            files=(_file("pkg.changes", COMMIT_SHA1, path="pkg/pkg.changes"),),
        )
        async with server.client() as http:
            changelog = await read_package_changelog(
                SuseGitClient(http, token=TEST_TOKEN), location
            )
        assert changelog is not None
        assert changelog.entry_count("CVE-2026-1000") == 1
        assert server.urls == [url]

    async def test_unserved_commit_raises_not_found(self) -> None:
        server = GitServer()
        server.add(self.LISTING, json_response({"message": "x"}, status=404))
        async with server.client() as http:
            with pytest.raises(SuseGitNotFoundError):
                await read_changelog(
                    SuseGitClient(http, token=TEST_TOKEN),
                    self.REPOSITORY,
                    commit=COMMIT_SHA256,
                    directory=None,
                )


@pytest.mark.unit
class TestTokenHost:
    """Testing Requirement 2: no request, with or without the token, reaches
    another host, whatever address SMELT or a submodule names, and no
    redirect is followed."""

    NAME = "SUSE:SLFO:1.2"

    def _smelt(self, server: GitServer, url: str) -> None:
        server.add(
            smelt(self.NAME),
            json_response(
                {
                    "status": "success",
                    "data": {
                        "results": [
                            {
                                "codestream": {
                                    "name": self.NAME,
                                    "type": "SLFO",
                                    "url": url,
                                }
                            }
                        ]
                    },
                }
            ),
        )

    @staticmethod
    def _assert_hosts(server: GitServer) -> None:
        for request in server.requests:
            if request.url.host == "src.suse.de":
                assert request.headers["authorization"] == f"token {TEST_TOKEN}"
            else:
                assert request.url.host == "smelt.example.test"
                assert "authorization" not in request.headers

    async def _locate(
        self, http: httpx.AsyncClient, client: SuseGitClient
    ) -> PackageLocation | PackageUnobservable | None:
        codestream = await fetch_codestream_location(http, codestream_name=self.NAME)
        if not isinstance(codestream, CodestreamLocation):
            return None
        commit = await client.get_branch_commit(
            codestream.repository, codestream.branch
        )
        return await find_package(
            client, codestream, commit=commit, package_name="curl"
        )

    async def _observe(
        self, server: GitServer, **options: Any
    ) -> PackageLocation | PackageUnobservable | None:
        """`options` are passed to the `httpx.AsyncClient`."""
        async with server.client(**options) as http:
            return await self._locate(http, SuseGitClient(http, token=TEST_TOKEN))

    @pytest.mark.parametrize("url", REJECTED_URLS)
    async def test_rejected_codestream_address_sends_no_git_request(
        self, url: str
    ) -> None:
        server = GitServer()
        self._smelt(server, url)
        assert await self._observe(server) is None
        assert [request.url.host for request in server.requests] == [
            "smelt.example.test"
        ]

    @pytest.mark.parametrize("url", REJECTED_SUBMODULE_URLS)
    async def test_rejected_submodule_address_sends_no_further_request(
        self, url: str
    ) -> None:
        server = GitServer()
        self._smelt(server, "https://src.suse.de/products/SLFO#slfo-1.2")
        server.add(
            gitea("/repos/products/SLFO/branches/slfo-1.2"),
            json_response({"commit": {"id": COMMIT_SHA256}}),
        )
        server.add(
            gitea(f"/repos/products/SLFO/contents/curl?ref={COMMIT_SHA256}"),
            json_response(
                {"type": "submodule", "sha": COMMIT_SHA1, "submodule_git_url": url}
            ),
        )
        result = await self._observe(server)
        assert result == PackageUnobservable(reason="unsupported_repository")
        assert len(server.requests) == 3
        self._assert_hosts(server)

    async def test_accepted_addresses_reach_only_src_suse_de(self) -> None:
        listing = gitea(f"/repos/pool/curl/contents?ref={COMMIT_SHA1}")
        raw = gitea(f"/repos/pool/curl/raw/curl.changes?ref={COMMIT_SHA1}")
        server = GitServer()
        self._smelt(server, "https://src.suse.de/products/SLFO#slfo-1.2")
        server.add(
            gitea("/repos/products/SLFO/branches/slfo-1.2"),
            json_response({"commit": {"id": COMMIT_SHA256}}),
        )
        server.add(
            gitea(f"/repos/products/SLFO/contents/curl?ref={COMMIT_SHA256}"),
            json_response(
                {
                    "type": "submodule",
                    "sha": COMMIT_SHA1,
                    "submodule_git_url": "../../pool/curl",
                }
            ),
        )
        server.add(
            listing,
            json_response(
                [
                    {
                        "type": "file",
                        "name": "curl.changes",
                        "path": "curl.changes",
                        "sha": OTHER_COMMIT,
                    }
                ]
            ),
        )
        server.add(raw, raw_response(SEPARATOR + b"Fictional entry CVE-2026-1000\n"))
        async with server.client() as http:
            client = SuseGitClient(http, token=TEST_TOKEN)
            location = await self._locate(http, client)
            assert isinstance(location, PackageLocation)
            assert location.repository.full_name == "pool/curl"
            changelog = await read_package_changelog(client, location)
        assert changelog is not None
        assert changelog.entry_count("CVE-2026-1000") == 1
        assert server.urls == [
            smelt(self.NAME),
            gitea("/repos/products/SLFO/branches/slfo-1.2"),
            gitea(f"/repos/products/SLFO/contents/curl?ref={COMMIT_SHA256}"),
            listing,
            raw,
        ]
        self._assert_hosts(server)
        # The requests built from the submodule address.
        for request in server.requests[-2:]:
            assert request.url.scheme == "https"
            assert request.url.host == "src.suse.de"
            assert request.url.port is None
            assert request.url.path.startswith("/api/v1/repos/pool/curl/")
            assert request.headers["authorization"] == f"token {TEST_TOKEN}"

    async def test_redirect_to_another_host_is_not_followed(self) -> None:
        server = GitServer()
        self._smelt(server, "https://src.suse.de/products/SLFO#slfo-1.2")
        server.add(
            gitea("/repos/products/SLFO/branches/slfo-1.2"),
            raw_response(
                status=302, headers={"location": "https://other.example.test/x"}
            ),
        )
        server.add("https://other.example.test/x", json_response({}))
        with pytest.raises(SuseGitError) as caught:
            await self._observe(
                server,
                follow_redirects=True,
                auth=("fictional-user", "fictional-pass"),
            )
        assert (caught.value.category, caught.value.http_status) == (
            "http_status",
            302,
        )
        assert [request.url.host for request in server.requests] == [
            "smelt.example.test",
            "src.suse.de",
        ]
        self._assert_hosts(server)
