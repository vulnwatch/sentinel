"""Contract tests of the SMELT codestream lookup against live fixtures.

docs/features/packages/git-track-release-detection.md (External Contract,
Codestream lookup) consumes `status` and `data.results[].codestream.name`,
`.type`, and `.url`. The fixtures were captured anonymously on 2026-12-28
(SMELT v3.103.1); provenance and sanitization are described in
`tests/support/suse_git.py`. SMELT returned every Git codestream of the
live sweep in the accepted form, so the rejected forms are covered only by
the unit tests.
"""

from __future__ import annotations

import json

import pytest

from app.config import settings
from app.services.packages.smelt_codestream_location import (
    CodestreamLocation,
    CodestreamUnobservable,
    fetch_codestream_location,
)
from tests.support.suse_git import (
    SMELT_FIXTURE_DIR,
    SMELT_TEST_API_URL,
    GitServer,
    load_smelt_fixture,
    raw_response,
    smelt,
)


@pytest.fixture(autouse=True)
def _smelt_api_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)


def _serve(server: GitServer, name: str, codestream_name: str) -> None:
    content = (SMELT_FIXTURE_DIR / f"maintained_codestream_{name}.json").read_bytes()
    server.add(
        smelt(codestream_name),
        raw_response(content, headers={"content-type": "application/json"}),
    )


@pytest.mark.unit
class TestCodestreamLookup:
    @pytest.mark.parametrize(
        ("name", "codestream_name", "repository", "branch"),
        [
            ("slfo", "SUSE:SLFO:1.2", "products/SLFO", "slfo-1.2"),
            (
                "sha1",
                "SUSE:ALP:Source:Standard:Core:1.0",
                "products/SUSE_ALP_Standard",
                "1.0",
            ),
            (
                "directory",
                "SUSE:SLFO:Products:MultiLinuxManagerTools:SL-Micro-6",
                "products/MultiLinuxManagerTools-SL-Micro",
                "6",
            ),
        ],
        ids=["slfo", "sha1", "directory"],
    )
    async def test_known_codestream_returns_its_location(
        self, name: str, codestream_name: str, repository: str, branch: str
    ) -> None:
        body = load_smelt_fixture(name)
        assert body["status"] == "success"
        codestream = body["data"]["results"][0]["codestream"]
        assert codestream["name"] == codestream_name
        assert codestream["type"] == "SLFO"
        server = GitServer()
        _serve(server, name, codestream_name)
        async with server.client() as http:
            location = await fetch_codestream_location(
                http, codestream_name=codestream_name
            )
        assert isinstance(location, CodestreamLocation)
        assert location.repository.full_name == repository
        assert location.branch == branch
        assert "authorization" not in server.requests[0].headers

    async def test_unknown_codestream_is_codestream_unknown(self) -> None:
        assert load_smelt_fixture("unknown")["data"]["results"] == []
        server = GitServer()
        _serve(server, "unknown", "SUSE:Fictional:Unknown:1.0")
        async with server.client() as http:
            location = await fetch_codestream_location(
                http, codestream_name="SUSE:Fictional:Unknown:1.0"
            )
        assert location == CodestreamUnobservable(reason="codestream_unknown")


@pytest.mark.unit
class TestSanitization:
    def test_fixtures_retain_no_personal_identifier_or_build_url(self) -> None:
        for path in sorted(SMELT_FIXTURE_DIR.glob("maintained_codestream_*.json")):
            text = path.read_text(encoding="utf-8")
            assert "@" not in text
            body = json.loads(text)
            for result in body["data"]["results"]:
                assert len(result["binary_packages"]) <= 1
                for target in result["targets"]:
                    assert target["product_definition"]["url"].startswith(
                        "https://build.example.invalid/"
                    )
