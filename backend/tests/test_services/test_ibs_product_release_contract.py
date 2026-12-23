"""Contract tests for the IBS documents of the Product track and GA evidence.

Contract under test: docs/features/integrations/ibs-integration.md (Project
Source Info: link context and `originproject`; Source Diff with Issue
Extraction: a history checksum as `rev`; Package Source History; Release
Request Collection Search; Project Metadata; Build Result Source Packages;
Product-Release Contract Verification Status) and
docs/features/packages/ibs-product-release-detection.md (IBS Operations,
Track Source, Release Revisions, Codestream GA Evidence), verified against
the sanitized live captures of 2026-12-15 and, for the build results,
2026-12-16 described in `tests/support/ibs_product_release_api.py`
(docs/conventions.md, External Integration Contract Verification). Every
consumed field is asserted for name, nesting, cardinality, and format, and
every recorded request against the form the specification defines; the
documents are read with the standard-library tree parser because the
fixtures are trusted.

The capture kept only allow-listed content, so the client tests add
unconsumed content back to synthetic documents. Not observed live and
therefore covered by synthetic documents only: HTTP 403 of the collection
search, of project metadata, and of the build result, an `originproject`
outside `SUSE:` or duplicated, a project link outside `SUSE:`, a `lock`
with other content, an entry of the collection in a state other than
`accepted`, a duplicate entry, a build result of a known release package
without a source RPM, a `.nosrc.rpm` source RPM, and malformed or
interrupted bodies. The media type of the earlier documents was not
observable through `osc api`; that of the build results (`text/xml`) was
recorded. Sentinel does not consume it.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from typing import Final

import pytest

from tests.support.ibs_api import LIVE_CHALLENGE
from tests.support.ibs_download import load_updateinfo_fixture
from tests.support.ibs_product_release_api import (
    BUILD_RESULT_ERROR_FIXTURES,
    BUILD_RESULT_FIXTURE_DATE,
    BUILD_RESULT_FIXTURES,
    BUILD_RESULT_SOURCE_RPMS,
    CODESTREAM,
    COLLECTION_FIXTURES,
    CVE,
    DIFF_FIXTURES,
    GA_CVE,
    GA_PROJECT,
    HISTORY_DIFF_FIXTURES,
    LTSS_REPOSITORY,
    LTSS_REVISIONS,
    META_FIXTURES,
    PACKAGE,
    PRESENT_REVISION,
    PRODUCT_RELEASE_FIXTURE_DATE,
    PRODUCT_RELEASE_FIXTURES,
    PRODUCT_UPDATE_PROJECT,
    ROOT_GA_PROJECT,
    SOURCEINFO_FIXTURES,
    TRACK_RELEASE_ACCEPTED_AT,
    TRACK_RELEASE_REQUEST,
    TWO_VERSIONS_BUILD_RESULTS,
    TWO_VERSIONS_FIXTURE_DATE,
    TWO_VERSIONS_PACKAGE,
    load_product_release_fixture,
    load_product_release_responses,
    product_release_fixture_paths,
    product_release_query,
    product_release_record,
)

pytestmark = pytest.mark.unit

_CHECKSUM: Final = re.compile(r"[0-9a-f]{32}")
_DECIMAL: Final = re.compile(r"[1-9][0-9]*")
_IBS_NAME: Final = re.compile(r"[A-Za-z0-9_.:+\-]{1,255}")
_TIMESTAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}")
_INCIDENT: Final = re.compile(r"SUSE:Maintenance:([1-9][0-9]*)")
_PREDICATE: Final = (
    "action[@type='maintenance_release' and target/@project='{codestream}' and "
    "starts-with(target/@package,'{package}.')] and state/@name='accepted'"
)
_ALLOWED: Final = {
    "project": {"name", "kind"},
    "link": {"project", "vrevmode"},
    "lock": set(),
    "build": set(),
    "publish": set(),
    "debuginfo": set(),
    "enable": {"repository", "arch"},
    "disable": {"repository", "arch"},
    "status": {"code"},
    "sourceinfolist": set(),
    "sourceinfo": {"package", "rev", "vrev", "srcmd5", "lsrcmd5", "verifymd5"},
    "linked": {"project", "package"},
    "originproject": set(),
    "error": set(),
    "revisionlist": set(),
    "revision": {"rev"},
    "srcmd5": set(),
    "time": set(),
    "requestid": set(),
    "sourcediff": {"key"},
    "old": {"project", "package", "rev", "srcmd5"},
    "new": {"project", "package", "rev", "srcmd5"},
    "files": set(),
    "issues": set(),
    "issue": {"state", "tracker", "name", "label"},
    "collection": {"matches"},
    "request": {"id"},
    "state": {"name", "created", "when", "superseded_by"},
    "action": {"type"},
    "source": {"project", "package", "rev"},
    "target": {"project", "package", "releaseproject"},
    "acceptinfo": {
        "rev",
        "srcmd5",
        "xsrcmd5",
        "osrcmd5",
        "oxsrcmd5",
        "oproject",
        "opackage",
    },
    "resultlist": {"state"},
    "result": {"project", "repository", "arch", "code", "state"},
    "binarylist": {"package"},
    "binary": {"filename", "size", "mtime"},
    "summary": set(),
    "details": set(),
}
_TEXT: Final = frozenset(
    {"originproject", "error", "srcmd5", "time", "requestid", "summary", "details"}
)
_SOURCE_RPM: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^-]*\.(src|nosrc)\.rpm")
_ARCHITECTURES: Final = ("i586", "x86_64", "s390x", "ppc64le", "aarch64")


def _root(name: str) -> ET.Element:
    return ET.fromstring(load_product_release_fixture(name))


def _entry(name: str, package: str) -> ET.Element:
    [entry] = [e for e in _root(name) if e.get("package") == package]
    return entry


def _history() -> dict[int, ET.Element]:
    return {int(r.get("rev", "")): r for r in _root("history_codestream")}


def _issue_labels(name: str, tracker: str = "cve") -> set[str]:
    return {
        issue.get("label", "")
        for issue in _root(name).iter("issue")
        if issue.get("tracker") == tracker
    }


class TestFixtureInventory:
    def test_every_fixture_is_recorded_and_every_record_has_a_fixture(self) -> None:
        recorded = set(load_product_release_responses()["documents"])
        stored = {path.name for path in product_release_fixture_paths()}
        expected = {f"{name}.xml" for name in PRODUCT_RELEASE_FIXTURES}
        assert recorded == stored == expected

    def test_capture_metadata(self) -> None:
        responses = load_product_release_responses()
        assert responses["captured_at"] == PRODUCT_RELEASE_FIXTURE_DATE
        assert responses["api_url"] == "https://api.suse.de"
        for name in (*BUILD_RESULT_FIXTURES, *BUILD_RESULT_ERROR_FIXTURES):
            record = product_release_record(name)
            assert record["captured_at"] == BUILD_RESULT_FIXTURE_DATE
            assert record["content_type"] == "text/xml"

    def test_only_the_unknown_project_and_package_failed(self) -> None:
        statuses = {
            name: product_release_record(name)["status"]
            for name in PRODUCT_RELEASE_FIXTURES
        }
        assert {name for name, status in statuses.items() if status != 200} == {
            "meta_error_unknown_project",
            "buildresult_error_unknown_package",
        }
        assert statuses["meta_error_unknown_project"] == 404
        assert statuses["buildresult_error_unknown_package"] == 404

    @pytest.mark.parametrize("name", PRODUCT_RELEASE_FIXTURES)
    def test_only_allow_listed_content_was_retained(self, name: str) -> None:
        for element in _root(name).iter():
            assert element.tag in _ALLOWED, element.tag
            assert set(element.attrib) <= _ALLOWED[element.tag], element.tag
            if element.tag not in _TEXT:
                assert not (element.text or "").strip(), element.tag

    @pytest.mark.parametrize("name", PRODUCT_RELEASE_FIXTURES)
    def test_every_project_is_in_the_suse_namespace(self, name: str) -> None:
        for element in _root(name).iter():
            for attribute in ("project", "releaseproject", "oproject"):
                value = element.get(attribute)
                assert value is None or value.startswith("SUSE:"), value
            if element.tag == "originproject":
                assert (element.text or "").startswith("SUSE:")

    def test_unauthenticated_reads_receive_the_live_challenge(self) -> None:
        unauthenticated = load_product_release_responses()["unauthenticated"]
        assert set(unauthenticated) == {
            "release_request_collection_search",
            "project_metadata",
        }
        for record in unauthenticated.values():
            assert record["status"] == 401
            assert record["www_authenticate"] == [LIVE_CHALLENGE]


class TestProjectMetadataContract:
    @pytest.mark.parametrize(
        ("name", "project"),
        [
            ("meta_codestream", CODESTREAM),
            ("meta_ga", GA_PROJECT),
            ("meta_root_ga", ROOT_GA_PROJECT),
            ("meta_product_update", PRODUCT_UPDATE_PROJECT),
        ],
    )
    def test_request_and_root_name_the_project(self, name: str, project: str) -> None:
        record = product_release_record(name)
        assert (record["method"], record["path"]) == ("GET", f"/source/{project}/_meta")
        assert product_release_query(name) == []
        root = _root(name)
        assert root.tag == "project"
        assert root.get("name") == project

    @pytest.mark.parametrize(
        ("name", "links"),
        [
            ("meta_codestream", [GA_PROJECT]),
            ("meta_ga", ["SUSE:SLE-15-SP3:Update"]),
            ("meta_root_ga", []),
            ("meta_product_update", ["SUSE:SLE-15-SP4:Update:Products:SLERT"]),
        ],
    )
    def test_links_are_direct_children_naming_one_project_each(
        self, name: str, links: list[str]
    ) -> None:
        root = _root(name)
        assert [link.get("project") for link in root.findall("link")] == links
        for link in root.iter("link"):
            assert _IBS_NAME.fullmatch(link.get("project", ""))
            assert list(link) == []
        assert len(list(root.iter("link"))) == len(links)

    @pytest.mark.parametrize(
        ("name", "locked"),
        [
            ("meta_codestream", False),
            ("meta_ga", True),
            ("meta_root_ga", True),
            ("meta_product_update", False),
        ],
    )
    def test_lock_is_one_lock_with_one_attribute_less_enable(
        self, name: str, locked: bool
    ) -> None:
        locks = _root(name).findall("lock")
        if not locked:
            assert locks == []
            return
        [lock] = locks
        [enable] = list(lock)
        assert enable.tag == "enable"
        assert enable.attrib == {}
        assert list(enable) == []

    @pytest.mark.parametrize("name", META_FIXTURES)
    def test_enable_elements_also_occur_outside_the_lock(self, name: str) -> None:
        root = _root(name)
        outside = [
            child
            for flags in root
            if flags.tag != "lock"
            for child in flags
            if child.tag == "enable"
        ]
        assert outside
        assert any(child.attrib == {} for child in outside)

    def test_unknown_project_is_a_404(self) -> None:
        record = product_release_record("meta_error_unknown_project")
        assert record["path"] == "/source/SUSE:Sentinel-Nonexistent-Project/_meta"
        assert _root("meta_error_unknown_project").attrib == {"code": "unknown_project"}

    def test_codestream_links_its_ga_project(self) -> None:
        [link] = _root("meta_codestream").findall("link")
        assert link.get("project") == _root("meta_ga").get("name")


class TestSourceInfoLinkContextContract:
    @pytest.mark.parametrize(
        ("name", "project", "packages"),
        [
            (
                "sourceinfo_codestream",
                CODESTREAM,
                [PACKAGE, "openssh", "zlib", "sentinel-nonexistent-pkg"],
            ),
            (
                "sourceinfo_ga",
                GA_PROJECT,
                [PACKAGE, "kernel-source", "openssh", "sentinel-nonexistent-pkg"],
            ),
        ],
    )
    def test_request_is_targeted_and_answers_each_package_once(
        self, name: str, project: str, packages: list[str]
    ) -> None:
        assert product_release_record(name)["path"] == f"/source/{project}"
        assert product_release_query(name) == [
            ("view", "info"),
            ("nofilename", "1"),
            *(("package", package) for package in packages),
        ]
        root = _root(name)
        assert root.tag == "sourceinfolist"
        assert Counter(entry.get("package") for entry in root) == Counter(packages)

    def test_package_of_the_codestream_links_its_incident_package(self) -> None:
        entry = _entry("sourceinfo_codestream", PACKAGE)
        assert _CHECKSUM.fullmatch(entry.get("srcmd5", ""))
        assert _CHECKSUM.fullmatch(entry.get("lsrcmd5", ""))
        assert entry.findall("originproject") == []
        [linked] = entry.findall("linked")
        assert linked.get("project") == CODESTREAM
        assert re.fullmatch(rf"{PACKAGE}\.[1-9][0-9]*", linked.get("package", ""))

    @pytest.mark.parametrize(
        ("name", "package", "origin"),
        [
            ("sourceinfo_codestream", "openssh", "SUSE:SLE-15-SP3:Update"),
            ("sourceinfo_codestream", "zlib", "SUSE:SLE-15:Update"),
            ("sourceinfo_ga", "openssh", "SUSE:SLE-15-SP3:Update"),
        ],
    )
    def test_inherited_package_names_one_origin_project_as_text(
        self, name: str, package: str, origin: str
    ) -> None:
        entry = _entry(name, package)
        [originproject] = entry.findall("originproject")
        assert originproject.text == origin
        assert originproject.attrib == {}
        assert list(originproject) == []
        assert _IBS_NAME.fullmatch(originproject.text or "")
        assert _CHECKSUM.fullmatch(entry.get("srcmd5", ""))
        assert entry.get("lsrcmd5") is not None
        assert entry.findall("linked")
        assert entry.find("error") is None

    def test_codestream_origin_differs_from_its_ga_project(self) -> None:
        [link] = _root("meta_codestream").findall("link")
        origin = _entry("sourceinfo_codestream", "openssh").findtext("originproject")
        assert origin != link.get("project")

    def test_ga_inherits_from_the_project_it_links(self) -> None:
        [link] = _root("meta_ga").findall("link")
        origin = _entry("sourceinfo_ga", "openssh").findtext("originproject")
        assert origin == link.get("project")

    @pytest.mark.parametrize("package", [PACKAGE, "kernel-source"])
    def test_self_contained_ga_package_has_no_link_context(self, package: str) -> None:
        entry = _entry("sourceinfo_ga", package)
        assert _CHECKSUM.fullmatch(entry.get("srcmd5", ""))
        assert entry.get("lsrcmd5") is None
        assert list(entry) == []

    @pytest.mark.parametrize("name", SOURCEINFO_FIXTURES)
    def test_package_neither_contained_nor_inherited_is_error_bearing(
        self, name: str
    ) -> None:
        entry = _entry(name, "sentinel-nonexistent-pkg")
        [error] = entry.findall("error")
        assert (error.text or "").startswith("404 ")
        assert entry.get("srcmd5") is None
        assert entry.get("lsrcmd5") is None
        assert entry.findall("linked")
        assert entry.findall("originproject") == []

    @pytest.mark.parametrize("name", SOURCEINFO_FIXTURES)
    def test_entry_children_are_link_context_or_error(self, name: str) -> None:
        for entry in _root(name):
            assert {child.tag for child in entry} <= {
                "linked",
                "originproject",
                "error",
            }
            assert len(entry.findall("originproject")) <= 1


class TestSourceHistoryContract:
    def test_request_is_the_unpaged_history(self) -> None:
        record = product_release_record("history_codestream")
        assert record["path"] == f"/source/{CODESTREAM}/{PACKAGE}/_history"
        assert product_release_query("history_codestream") == []

    def test_history_is_complete_and_every_revision_names_a_request(self) -> None:
        history = _history()
        assert sorted(history) == list(range(1, len(history) + 1))
        for revision in history.values():
            assert _CHECKSUM.fullmatch(revision.findtext("srcmd5") or "")
            assert _DECIMAL.fullmatch(revision.findtext("time") or "")
            assert _DECIMAL.fullmatch(revision.findtext("requestid") or "")

    def test_every_history_request_is_in_the_release_collection(self) -> None:
        requested = {int(r.findtext("requestid") or 0) for r in _history().values()}
        collected = {int(r.get("id", "")) for r in _root("collection_release")}
        assert requested == collected


class TestHistoricalIssueSetContract:
    @pytest.mark.parametrize(("name", "revision"), HISTORY_DIFF_FIXTURES.items())
    def test_request_names_the_history_checksum_from_the_empty_tree(
        self, name: str, revision: int
    ) -> None:
        record = product_release_record(name)
        assert (record["method"], record["path"]) == (
            "POST",
            f"/source/{CODESTREAM}/{PACKAGE}",
        )
        checksum = _history()[revision].findtext("srcmd5")
        assert product_release_query(name) == [
            ("cmd", "diff"),
            ("view", "xml"),
            ("onlyissues", "1"),
            ("expand", "1"),
            ("orev", "0"),
            ("rev", checksum),
        ]
        root = _root(name)
        assert root.tag == "sourcediff"
        [old] = root.findall("old")
        [new] = root.findall("new")
        assert old.get("rev") == "0"
        assert new.get("rev") == checksum
        # The expanded state of a history checksum is another checksum.
        assert _CHECKSUM.fullmatch(new.get("srcmd5", ""))
        assert new.get("srcmd5") != checksum

    @pytest.mark.parametrize("name", DIFF_FIXTURES)
    def test_every_reference_of_the_state_is_added(self, name: str) -> None:
        [issues] = _root(name).findall("issues")
        assert len(issues) > 100
        for issue in issues:
            assert issue.tag == "issue"
            assert issue.get("state") == "added"
            assert issue.get("tracker") in {"cve", "bnc"}
            assert issue.get("name")
            assert issue.get("label")

    def test_cve_is_absent_before_and_present_after_its_release(self) -> None:
        assert CVE not in _issue_labels("diff_history_absent")
        assert CVE in _issue_labels("diff_history_present")
        assert _issue_labels("diff_history_absent") < _issue_labels(
            "diff_history_present"
        )

    @pytest.mark.parametrize(
        ("name", "project", "source_info"),
        [
            ("diff_current", CODESTREAM, "sourceinfo_codestream"),
            ("diff_ga", GA_PROJECT, "sourceinfo_ga"),
        ],
    )
    def test_current_state_is_read_at_the_expanded_checksum_of_source_info(
        self, name: str, project: str, source_info: str
    ) -> None:
        record = product_release_record(name)
        assert (record["method"], record["path"]) == (
            "POST",
            f"/source/{project}/{PACKAGE}",
        )
        srcmd5 = _entry(source_info, PACKAGE).get("srcmd5")
        assert product_release_query(name) == [
            ("cmd", "diff"),
            ("view", "xml"),
            ("onlyissues", "1"),
            ("expand", "1"),
            ("orev", "0"),
            ("rev", srcmd5),
        ]
        [new] = _root(name).findall("new")
        assert new.get("project") == project
        assert new.get("rev") == new.get("srcmd5") == srcmd5

    def test_last_history_revision_expands_to_the_current_state(self) -> None:
        """The history checksum of the last revision is the local link
        checksum of source info, and its expanded state, with the same issue
        set, is the current `srcmd5`."""
        last = max(_history())
        assert last == LTSS_REVISIONS[-1]
        checksum = _history()[last].findtext("srcmd5")
        current = _entry("sourceinfo_codestream", PACKAGE)
        assert checksum == current.get("lsrcmd5")
        [new] = _root("diff_history_27").findall("new")
        assert new.get("srcmd5") == current.get("srcmd5")
        for tracker in ("cve", "bnc"):
            assert _issue_labels("diff_history_27", tracker) == _issue_labels(
                "diff_current", tracker
            )

    def test_cve_presence_across_the_ltss_builds(self) -> None:
        """CVE-2025-11563 is absent from every LTSS build before revision 23
        and present from it on; `GA_CVE` is in the GA project and in every
        LTSS build, and the GA project does not carry CVE-2025-11563."""
        present = {
            revision
            for name, revision in HISTORY_DIFF_FIXTURES.items()
            if CVE in _issue_labels(name)
        }
        assert present == {r for r in LTSS_REVISIONS if r >= PRESENT_REVISION}
        assert CVE in _issue_labels("diff_current")
        assert CVE not in _issue_labels("diff_ga")
        for name in (*HISTORY_DIFF_FIXTURES, "diff_current", "diff_ga"):
            assert GA_CVE in _issue_labels(name), name
        assert _issue_labels("diff_ga") <= _issue_labels("diff_history_16")

    def test_ltss_repository_is_reached_by_exactly_the_ltss_revisions(self) -> None:
        reached = set()
        history = {
            int(r.findtext("requestid") or 0): rev for rev, r in _history().items()
        }
        for request in _root("collection_release"):
            targets = {
                target.get("project")
                for action in request.findall("action")
                if action.get("type") == "maintenance_release"
                for target in action.findall("target")
            }
            if LTSS_REPOSITORY in targets:
                reached.add(history[int(request.get("id", ""))])
        assert sorted(reached) == list(LTSS_REVISIONS)

    def test_track_release_request_and_its_acceptance_time(self) -> None:
        [request] = [
            r
            for r in _root("collection_release")
            if r.get("id") == str(TRACK_RELEASE_REQUEST)
        ]
        assert _history()[PRESENT_REVISION].findtext("requestid") == str(
            TRACK_RELEASE_REQUEST
        )
        [state] = request.findall("state")
        assert (
            datetime.fromisoformat(state.get("when", "")).replace(tzinfo=UTC)
            == TRACK_RELEASE_ACCEPTED_AT
        )


class TestReleaseRequestCollectionContract:
    @pytest.mark.parametrize(
        ("name", "package", "extra"),
        [
            ("collection_release", PACKAGE, []),
            ("collection_release_limited", PACKAGE, [("limit", "2")]),
            ("collection_release_empty", "sentinel-nonexistent-pkg", []),
        ],
    )
    def test_request_uses_the_typed_release_predicate(
        self, name: str, package: str, extra: list[tuple[str, str]]
    ) -> None:
        record = product_release_record(name)
        assert (record["method"], record["path"]) == ("GET", "/search/request")
        predicate = _PREDICATE.format(codestream=CODESTREAM, package=package)
        assert product_release_query(name) == [("match", predicate), *extra]

    @pytest.mark.parametrize(
        ("name", "matches", "entries"),
        [
            ("collection_release", 27, 27),
            ("collection_release_limited", 27, 2),
            ("collection_release_empty", 0, 0),
        ],
    )
    def test_matches_reports_the_total_also_when_entries_are_limited(
        self, name: str, matches: int, entries: int
    ) -> None:
        root = _root(name)
        assert root.tag == "collection"
        assert root.get("matches") == str(matches)
        assert [child.tag for child in root] == ["request"] * entries

    @pytest.mark.parametrize("name", COLLECTION_FIXTURES)
    def test_entries_have_the_point_detail_shape(self, name: str) -> None:
        numbers = [int(entry.get("id", "")) for entry in _root(name)]
        assert len(set(numbers)) == len(numbers)
        for entry in _root(name):
            assert _DECIMAL.fullmatch(entry.get("id", ""))
            [state] = entry.findall("state")
            assert state.get("name") == "accepted"
            assert _TIMESTAMP.fullmatch(state.get("created", ""))
            assert _TIMESTAMP.fullmatch(state.get("when", ""))
            assert state.get("superseded_by") is None
            actions = entry.findall("action")
            assert actions
            for action in actions:
                assert action.get("type") == "maintenance_release"
                [source] = action.findall("source")
                [target] = action.findall("target")
                for value in (
                    source.get("project", ""),
                    source.get("package", ""),
                    target.get("project", ""),
                    target.get("package", ""),
                ):
                    assert _IBS_NAME.fullmatch(value)
                [acceptinfo] = action.findall("acceptinfo")
                assert _DECIMAL.fullmatch(acceptinfo.get("rev", ""))
                for attribute in ("srcmd5", "osrcmd5", "oxsrcmd5", "xsrcmd5"):
                    checksum = acceptinfo.get(attribute)
                    assert checksum is None or _CHECKSUM.fullmatch(checksum)

    def test_each_request_releases_the_package_and_its_patchinfo(self) -> None:
        for entry in _root("collection_release"):
            matching = []
            for action in entry.findall("action"):
                source, target = action.find("source"), action.find("target")
                assert source is not None
                assert target is not None
                incident = _INCIDENT.fullmatch(source.get("project", ""))
                assert incident is not None
                number = incident.group(1)
                assert target.get("package", "").endswith(f".{number}")
                if target.get("package") == f"{PACKAGE}.{number}":
                    assert target.get("project") == CODESTREAM
                    matching.append(action)
                else:
                    assert source.get("package") == "patchinfo"
                    assert target.get("package") == f"patchinfo.{number}"
                    assert target.get("project", "").startswith(
                        ("SUSE:Updates:", CODESTREAM)
                    )
            assert len(matching) == 1

    def test_patchinfo_targets_name_product_repositories(self) -> None:
        targets = {
            target.get("project", "")
            for target in _root("collection_release").iter("target")
        }
        assert "SUSE:Updates:SLE-Product-SLES:15-SP4-LTSS:x86_64" in targets
        assert "SUSE:Updates:SLE-Module-Basesystem:15-SP4:x86_64" in targets

    def test_acceptance_follows_the_history_revision_it_created(self) -> None:
        when = {
            int(entry.get("id", "")): datetime.fromisoformat(
                entry.find("state").get("when", "")  # type: ignore[union-attr]
            ).replace(tzinfo=UTC)
            for entry in _root("collection_release")
        }
        for revision in _history().values():
            created = datetime.fromtimestamp(int(revision.findtext("time") or 0), UTC)
            accepted = when[int(revision.findtext("requestid") or 0)]
            assert 0 < (accepted - created).total_seconds() < 3600

    def test_limited_entries_are_entries_of_the_complete_collection(self) -> None:
        def shape(entry: ET.Element) -> list[tuple[str, dict[str, str]]]:
            return [(element.tag, element.attrib) for element in entry.iter()]

        complete = {
            entry.get("id"): shape(entry) for entry in _root("collection_release")
        }
        for entry in _root("collection_release_limited"):
            assert complete[entry.get("id")] == shape(entry)


def _requested(name: str) -> list[str]:
    return [value for key, value in product_release_query(name) if key == "package"]


def _source_rpms(binarylist: ET.Element) -> list[str]:
    return [
        binary.get("filename", "")
        for binary in binarylist
        if binary.get("filename", "").endswith((".src.rpm", ".nosrc.rpm"))
    ]


class TestBuildResultContract:
    @pytest.mark.parametrize(
        ("name", "packages"),
        [
            ("buildresult_release_packages", ["libvpx.83101", "libvpx.83102"]),
            ("buildresult_multibuild", ["systemd.83103"]),
            ("buildresult_error_unknown_package", ["libvpx.83101", "libvpx.1"]),
        ],
    )
    def test_request_names_the_standard_repository_and_every_package(
        self, name: str, packages: list[str]
    ) -> None:
        record = product_release_record(name)
        assert (record["method"], record["path"]) == (
            "GET",
            f"/build/{CODESTREAM}/_result",
        )
        assert product_release_query(name) == [
            ("view", "binarylist"),
            ("repository", "standard"),
            ("multibuild", "1"),
            *(("package", package) for package in packages),
        ]

    @pytest.mark.parametrize("name", BUILD_RESULT_FIXTURES)
    def test_one_result_per_architecture_of_the_requested_repository(
        self, name: str
    ) -> None:
        root = _root(name)
        assert root.tag == "resultlist"
        assert [child.tag for child in root] == ["result"] * len(_ARCHITECTURES)
        assert [result.get("arch") for result in root] == list(_ARCHITECTURES)
        for result in root:
            assert result.get("project") == CODESTREAM
            assert result.get("repository") == "standard"
            assert {child.tag for child in result} == {"binarylist"}

    @pytest.mark.parametrize("name", BUILD_RESULT_FIXTURES)
    def test_binary_lists_name_a_requested_package_or_one_of_its_flavors(
        self, name: str
    ) -> None:
        requested = _requested(name)
        for result in _root(name):
            for binarylist in result:
                package, _, flavor = binarylist.get("package", "").partition(":")
                assert package in requested
                if flavor:
                    assert ":" not in flavor
            # Every requested package has a list in every architecture.
            assert {b.get("package") for b in result} >= set(requested)

    def test_multibuild_flavor_has_its_own_binary_list_and_source_rpm(self) -> None:
        for result in _root("buildresult_multibuild"):
            lists = {b.get("package"): _source_rpms(b) for b in result}
            assert lists == {
                "systemd.83103": ["systemd-249.17-150400.8.64.1.src.rpm"],
                "systemd.83103:mini": ["systemd-mini-249.17-150400.8.64.1.src.rpm"],
            }

    @pytest.mark.parametrize("name", BUILD_RESULT_FIXTURES)
    def test_every_binary_list_names_one_source_rpm_among_other_files(
        self, name: str
    ) -> None:
        for binarylist in _root(name).iter("binarylist"):
            [source] = _source_rpms(binarylist)
            assert len(source) <= 255
            assert source.isascii()
            assert _SOURCE_RPM.fullmatch(source)
            names = [binary.get("filename", "") for binary in binarylist]
            assert any(n.endswith(".rpm") and n != source for n in names)
            assert {"_buildenv", "_statistics"} <= set(names)
            for binary in binarylist:
                assert list(binary) == []
                assert _DECIMAL.fullmatch(binary.get("size", ""))
                assert _DECIMAL.fullmatch(binary.get("mtime", ""))

    def test_imported_binaries_are_binary_rpms_not_source_rpms(self) -> None:
        imported = [
            binary.get("filename", "")
            for binary in _root("buildresult_release_packages").iter("binary")
            if binary.get("filename", "").startswith("::import::")
        ]
        assert imported
        assert all(n.endswith(".rpm") for n in imported)
        assert not [n for n in imported if n.endswith((".src.rpm", ".nosrc.rpm"))]

    @pytest.mark.parametrize("name", BUILD_RESULT_FIXTURES)
    def test_source_rpms_per_package_across_architectures(self, name: str) -> None:
        folded: dict[str, set[str]] = {p: set() for p in _requested(name)}
        for binarylist in _root(name).iter("binarylist"):
            package = binarylist.get("package", "").partition(":")[0]
            folded[package].update(_source_rpms(binarylist))
        assert folded == BUILD_RESULT_SOURCE_RPMS[name]
        every = [rpm for rpms in folded.values() for rpm in rpms]
        assert len(every) == len(set(every))

    def test_one_unknown_package_is_a_404_for_the_whole_request(self) -> None:
        [unknown] = BUILD_RESULT_ERROR_FIXTURES
        record = product_release_record(unknown)
        assert record["status"] == 404
        root = _root(unknown)
        assert root.tag == "status"
        assert root.findtext("summary") == "unknown package 'libvpx.1'"
        assert len(load_product_release_fixture(unknown)) == record["content_length"]
        # The known package of the same request answers alone.
        assert "libvpx.83101" in _requested("buildresult_release_packages")


class TestTwoVersionsContract:
    """The two `gnutls` versions of SLES 12 SP5 LTSS Extended Security: the
    source RPM that each advisory names is the one that exactly one of the
    two codestreams built (ibs-product-release-detection.md, Advisory
    Attribution)."""

    @pytest.mark.parametrize("name", TWO_VERSIONS_BUILD_RESULTS)
    def test_build_result_names_the_source_rpm_in_every_architecture(
        self, name: str
    ) -> None:
        codestream, package, source_rpm = TWO_VERSIONS_BUILD_RESULTS[name]
        record = product_release_record(name)
        assert record["captured_at"] == TWO_VERSIONS_FIXTURE_DATE
        assert record["content_type"] == "text/xml"
        assert (record["method"], record["path"]) == (
            "GET",
            f"/build/{codestream}/_result",
        )
        assert product_release_query(name) == [
            ("view", "binarylist"),
            ("repository", "standard"),
            ("multibuild", "1"),
            ("package", package),
        ]
        root = _root(name)
        assert root.tag == "resultlist"
        assert len(root) == 6
        for result in root:
            assert result.get("project") == codestream
            assert result.get("repository") == "standard"
            [binarylist] = result
            assert binarylist.get("package") == package
            assert _source_rpms(binarylist) == [source_rpm]

    def test_each_advisory_names_the_source_rpm_of_one_codestream(self) -> None:
        named = {}
        for update in ET.fromstring(load_updateinfo_fixture("two_versions")):
            [source] = [
                entry.get("src", "")
                for entry in update.iter("package")
                if entry.get("arch") == "src"
                and entry.get("name") == TWO_VERSIONS_PACKAGE
            ]
            named[update.findtext("id", "").rpartition("-")[2]] = source
        older = TWO_VERSIONS_BUILD_RESULTS["buildresult_two_versions_older"][2]
        newer = TWO_VERSIONS_BUILD_RESULTS["buildresult_two_versions_newer"][2]
        assert named == {"2923": f"src/{newer}", "2924": f"src/{older}"}
