"""Sanitized IBS fixtures of the Product track and GA evidence, and their loader.

The documents under `backend/tests/fixtures/ibs/product_release/` were
captured read-only from the IBS API (`https://api.suse.de`) on 2026-12-15
with `secbox osc -A https://api.suse.de api [-X POST] ...`
(docs/conventions.md, External Integration Contract Verification;
docs/features/integrations/ibs-integration.md, Project Source Info, Source
Diff with Issue Extraction, Package Source History, Release Request
Collection Search, Project Metadata, Product-Release Contract Verification
Status). Each call ran in a capture process that kept stdout and stderr in
memory and wrote only an allow-listed rebuild of the document; nothing raw
reached a terminal or a file. `responses.json` records the method, path,
ordered query, and status of each request. The capture account was a
personal exploratory account; what the release request collection returns
to Sentinel's dedicated account is not verified here.

Kept elements and attributes:

- project metadata: `project/@name`, `@kind`; every `link` with its
  attributes (`project`, `vrevmode`); `lock`, `build`, `publish`, and
  `debuginfo` with their `enable` and `disable` children and attributes.
  The `title`, `description`, `repository`, `person`, and `group` elements
  were dropped: roles name accounts. An error response: `status/@code`.
- source info: every `sourceinfo` attribute and the `linked`,
  `originproject`, and `error` children, as served.
- source history: `revision/@rev` with its `srcmd5`, `time`, and
  `requestid` children (the `user`, `comment`, and `version` children and
  the `vrev` attribute were dropped).
- historical issue sets: `sourcediff/@key`, `old` and `new` with their
  attributes, an empty `files`, `issues`, and `issue/@state`, `@tracker`,
  `@name`, `@label` of the `cve` and `bnc` trackers only (other trackers and
  the issue `url` were dropped).
- release request collections: `collection/@matches`, `request/@id`;
  `state/@name`, `@created`, `@when`, `@superseded_by`; `action/@type`;
  `source/@project`, `@package`, `@rev`; `target/@project`, `@package`,
  `@releaseproject`; `acceptinfo/@rev`, `@srcmd5`, `@xsrcmd5`, `@osrcmd5`,
  `@oxsrcmd5`, `@oproject`, `@opackage`. The request `creator`, the state
  `who` and comment, and the `description`, `review`, `history`, and
  `options` elements were dropped.

Values: request numbers are fictional (from 930001, ascending in the real
order, also in history `requestid`), incident numbers are fictional (from
83001, ascending in the real order, in `SUSE:Maintenance:{n}` projects and
`.{n}` package suffixes), and every checksum is a fictional MD5-shaped value
that keeps the equalities of the live data across all documents of this
group, including the recorded queries. Revision numbers, timestamps,
project and package names, and the public CVE and bug identifiers are as
served. Every captured project is a `SUSE:` project; no personal
identifier remained after the allow-list.

One coherent chain for `curl` in `SUSE:SLE-15-SP4:Update`:

- `sourceinfo_codestream`: `curl` (a package of the codestream, a link to
  its last incident package: `lsrcmd5` and one `linked` child), `openssh`
  and `zlib` (inherited through the project link: an `originproject` child
  naming `SUSE:SLE-15-SP3:Update` and `SUSE:SLE-15:Update`, plus `lsrcmd5`
  and `linked` children), and the fictional `sentinel-nonexistent-pkg` (an
  `error` child, no checksum, and `linked` children);
- `history_codestream`: the complete history, 27 revisions, each with a
  `requestid`;
- `collection_release`: the accepted release requests of `curl` into the
  codestream (`matches="27"`, 27 entries, one per history `requestid`),
  each with the `curl.{n}` codestream action and the incident's `patchinfo`
  actions to the codestream and to `SUSE:Updates:` repositories;
  `collection_release_limited` is the same search with `limit=2`
  (`matches="27"`, two entries), which Sentinel never sends; and
  `collection_release_empty` the search for `sentinel-nonexistent-pkg.`
  (`matches="0"`);
- `diff_history_absent` and `diff_history_present`: the `orev=0` issue sets
  at the history checksums of revisions 20 and 23, without and with
  CVE-2025-11563;
- `diff_history_{16,17,19,24,25,27}`: the `orev=0` issue sets at the
  history checksums of the other revisions whose release reached
  `SUSE:Updates:SLE-Product-SLES:15-SP4-LTSS:x86_64` (16, 17, and 19
  without CVE-2025-11563; 24, 25, and 27 with it), and `diff_current` the
  issue set of the current expanded `srcmd5` of `sourceinfo_codestream`,
  equal to that of revision 27;
- `meta_codestream`: one `link`, to `SUSE:SLE-15-SP4:GA`, no `lock`, and
  `enable` elements in its `publish` and `debuginfo` flags.

And for the GA evidence: `meta_ga` (`SUSE:SLE-15-SP4:GA`, one `link` to
`SUSE:SLE-15-SP3:Update`, `<lock><enable/></lock>`), `sourceinfo_ga`
(`curl` and `kernel-source` self-contained, `openssh` inherited from the
GA project's own link, and the error-bearing `sentinel-nonexistent-pkg`),
`diff_ga` (the `orev=0` issue set of the expanded `srcmd5` of `curl` in
the GA project: every one of its CVEs, CVE-2022-27782 among them, is also
in every issue set above, and CVE-2025-11563 is not),
`meta_root_ga` (`SUSE:SLE-15:GA`, locked, without `link`),
`meta_product_update` (a product update project linked to its base
project), and `meta_error_unknown_project` (HTTP 404 `unknown_project`).

The issue sets of revisions 16, 17, 19, 24, 25, and 27, of the current
state, and of the GA project were captured on the same day, for #1489, by
the same process and allow-list: each live checksum that an earlier
document of this group already contained keeps that document's fictional
value (the history checksum of revision 27 is the `lsrcmd5` of
`sourceinfo_codestream`, and its expanded checksum the current `srcmd5`),
and the issue sets of revisions 20 and 23 were read again and had not
changed.

Evidence observed during the capture and not stored: the issue set at the
history checksum of the last revision equalled the one at the current
expanded `srcmd5` of source info, and without `expand=1` the same history
checksum returned no issue; each release request's `state/@when` followed
the time of the history revision that it created by 9 to 532 seconds; and
the anonymous collection search and project metadata requests received
HTTP 401 with the live `Signature` challenge (`unauthenticated` in
`responses.json`).

The build results (ibs-integration.md, Build Result Source Packages) were
captured read-only on 2026-12-16 with `secbox osc -A https://api.suse.de
api ...`, by the same kind of capture process; their records in
`responses.json` carry their own `captured_at`, the media type
(`text/xml`), and the `Content-Length`, which `osc --http-full-debug`
reported through an allow-list that kept only the header names and these
two values. Kept: `resultlist/@state`; `result/@project`, `@repository`,
`@arch`, `@code`, `@state`; `binarylist/@package`; and
`binary/@filename`, `@size`, `@mtime`: every element and attribute that
the live documents had, none trimmed. Values: the incident numbers are
fictional (from 83101, ascending in the real order, also in the recorded
queries), `resultlist/@state`, an MD5-shaped value, is a fictional one,
and file names, sizes, and times are as served; no personal identifier was
present.

- `buildresult_release_packages`: the two release packages
  `libvpx.83101` and `libvpx.83102` of `SUSE:SLE-15-SP4:Update`: five
  `result` elements (`i586`, `x86_64`, `s390x`, `ppc64le`, `aarch64`),
  each with one non-empty `binarylist` per package that names one source
  RPM (`libvpx-1.11.0-150400.3.3.1.src.rpm` and
  `libvpx-1.11.0-150400.3.7.1.src.rpm`) beside binary RPMs, build
  environment, statistics, provenance, and log files; the `i586` lists
  also name `::import::i586::` binaries;
- `buildresult_multibuild`: the release package `systemd.83103`, whose
  `mini` flavor has its own `systemd.83103:mini` binary list in every
  architecture with its own source RPM
  (`systemd-mini-249.17-150400.8.64.1.src.rpm` beside
  `systemd-249.17-150400.8.64.1.src.rpm`);
- `buildresult_error_unknown_package`: HTTP 404 for a request naming
  `libvpx.83101` and the unknown `libvpx.1`. `osc api` does not print an
  error body; it printed `HTTP Error 404: unknown package 'libvpx.1'`, and
  the stored document is the OBS backend status document for that reason,
  whose length equals the live `Content-Length` (130). `IBSClient` never
  reads this body.

Two more build results were captured in the same way on 2026-12-23, for
Advisory Attribution (#1526): `buildresult_two_versions_older` and
`buildresult_two_versions_newer`, the release packages `gnutls.83202` of
`SUSE:SLE-12-SP3:Update` and `gnutls.83201` of `SUSE:SLE-12-SP5:Update`
(fictional incident numbers, in the real order), whose source RPMs the two
advisories of the `updateinfo_two_versions` fixture of
`tests/support/ibs_download.py` name.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import httpx

from tests.support.ibs_api import FIXTURE_DIR, IBSServer, status_response, xml_response

PRODUCT_RELEASE_FIXTURE_DIR: Final = FIXTURE_DIR / "product_release"
PRODUCT_RELEASE_FIXTURE_DATE: Final = "2026-12-15"

CODESTREAM: Final = "SUSE:SLE-15-SP4:Update"
GA_PROJECT: Final = "SUSE:SLE-15-SP4:GA"
ROOT_GA_PROJECT: Final = "SUSE:SLE-15:GA"
PRODUCT_UPDATE_PROJECT: Final = "SUSE:SLE-15-SP4:Update:Products:SLERT:Update"
PACKAGE: Final = "curl"
CVE: Final = "CVE-2025-11563"
GA_CVE: Final = "CVE-2022-27782"
"""A CVE of the GA project's `curl` that every captured issue set contains."""
ABSENT_REVISION: Final = 20
PRESENT_REVISION: Final = 23
LTSS_REPOSITORY: Final = "SUSE:Updates:SLE-Product-SLES:15-SP4-LTSS:x86_64"
LTSS_REVISIONS: Final = (16, 17, 19, 20, 23, 24, 25, 27)
"""The history revisions whose release reached `LTSS_REPOSITORY`."""
TRACK_RELEASE_REQUEST: Final = 930023
"""The release request of revision 23, the first of the latest run of
`LTSS_REPOSITORY` builds that carry `CVE`."""
TRACK_RELEASE_ACCEPTED_AT: Final = datetime(2026, 3, 17, 19, 57, 2, tzinfo=UTC)
"""Its `state/@when`."""

HISTORY_DIFF_FIXTURES: Final[dict[str, int]] = {
    "diff_history_16": 16,
    "diff_history_17": 17,
    "diff_history_19": 19,
    "diff_history_absent": ABSENT_REVISION,
    "diff_history_present": PRESENT_REVISION,
    "diff_history_24": 24,
    "diff_history_25": 25,
    "diff_history_27": 27,
}
"""Each issue set at a history checksum and its revision."""

META_FIXTURES: Final = (
    "meta_codestream",
    "meta_ga",
    "meta_root_ga",
    "meta_product_update",
)
META_ERROR_FIXTURES: Final = ("meta_error_unknown_project",)
SOURCEINFO_FIXTURES: Final = ("sourceinfo_codestream", "sourceinfo_ga")
HISTORY_FIXTURES: Final = ("history_codestream",)
DIFF_FIXTURES: Final = (*HISTORY_DIFF_FIXTURES, "diff_current", "diff_ga")
COLLECTION_FIXTURES: Final = (
    "collection_release",
    "collection_release_limited",
    "collection_release_empty",
)
BUILD_RESULT_FIXTURES: Final = (
    "buildresult_release_packages",
    "buildresult_multibuild",
)
BUILD_RESULT_ERROR_FIXTURES: Final = ("buildresult_error_unknown_package",)
BUILD_RESULT_FIXTURE_DATE: Final = "2026-12-16"
BUILD_RESULT_SOURCE_RPMS: Final[dict[str, dict[str, frozenset[str]]]] = {
    "buildresult_release_packages": {
        "libvpx.83101": frozenset({"libvpx-1.11.0-150400.3.3.1.src.rpm"}),
        "libvpx.83102": frozenset({"libvpx-1.11.0-150400.3.7.1.src.rpm"}),
    },
    "buildresult_multibuild": {
        "systemd.83103": frozenset(
            {
                "systemd-249.17-150400.8.64.1.src.rpm",
                "systemd-mini-249.17-150400.8.64.1.src.rpm",
            }
        ),
    },
}
"""The source RPMs of each requested release package of each build result,
its flavors folded in."""
TWO_VERSIONS_PACKAGE: Final = "gnutls"
TWO_VERSIONS_FIXTURE_DATE: Final = "2026-12-23"
TWO_VERSIONS_BUILD_RESULTS: Final[dict[str, tuple[str, str, str]]] = {
    "buildresult_two_versions_older": (
        "SUSE:SLE-12-SP3:Update",
        "gnutls.83202",
        "gnutls-3.3.27-3.21.1.src.rpm",
    ),
    "buildresult_two_versions_newer": (
        "SUSE:SLE-12-SP5:Update",
        "gnutls.83201",
        "gnutls-3.4.17-8.26.1.src.rpm",
    ),
}
"""The codestream, release package, and source RPM of each build result of
the two `gnutls` versions that one Product ships."""
PRODUCT_RELEASE_FIXTURES: Final = (
    *META_FIXTURES,
    *META_ERROR_FIXTURES,
    *SOURCEINFO_FIXTURES,
    *HISTORY_FIXTURES,
    *DIFF_FIXTURES,
    *COLLECTION_FIXTURES,
    *BUILD_RESULT_FIXTURES,
    *BUILD_RESULT_ERROR_FIXTURES,
    *TWO_VERSIONS_BUILD_RESULTS,
)


def load_product_release_fixture(name: str) -> bytes:
    """The bytes of fixture `name` (without the `.xml` suffix)."""
    return (PRODUCT_RELEASE_FIXTURE_DIR / f"{name}.xml").read_bytes()


def load_product_release_responses() -> dict[str, Any]:
    """The parsed `product_release/responses.json`."""
    data: dict[str, Any] = json.loads(
        (PRODUCT_RELEASE_FIXTURE_DIR / "responses.json").read_text(encoding="utf-8")
    )
    return data


def product_release_record(name: str) -> dict[str, Any]:
    """The recorded method, path, query, and status of fixture `name`."""
    record: dict[str, Any] = load_product_release_responses()["documents"][
        f"{name}.xml"
    ]
    return record


def product_release_query(name: str) -> list[tuple[str, str]]:
    """The ordered query of the live request that produced fixture `name`."""
    return [(key, value) for key, value in product_release_record(name)["query"]]


def product_release_fixture_paths() -> list[Path]:
    """Every stored document of this group."""
    return sorted(PRODUCT_RELEASE_FIXTURE_DIR.glob("*.xml"))


def serve_product_release_fixture(server: IBSServer, name: str) -> None:
    """Route fixture `name` on `server` at its recorded method and path, with
    its recorded status."""
    record = product_release_record(name)
    document = load_product_release_fixture(name)
    status = record["status"]
    responder = (
        xml_response(document) if status == 200 else status_response(status, document)
    )
    server.route(record["method"], record["path"], responder)


def serve_product_release_chain(server: IBSServer) -> list[tuple[str, str]]:
    """Route every 200 document of this group on `server`: metadata, source
    info, history, and the complete release collection at their recorded
    paths, and each issue set at its recorded path and `rev` (an issue set
    of another `rev` answers HTTP 404). Returns the `(path, rev)` of every
    served issue set, in request order."""
    served: list[tuple[str, str]] = []
    diffs: dict[tuple[str, str], bytes] = {}
    for name in (
        *META_FIXTURES,
        *SOURCEINFO_FIXTURES,
        *HISTORY_FIXTURES,
        "collection_release",
    ):
        serve_product_release_fixture(server, name)
    for name in DIFF_FIXTURES:
        record = product_release_record(name)
        rev = dict(product_release_query(name))["rev"]
        diffs[(record["path"], rev)] = load_product_release_fixture(name)

    def respond(request: httpx.Request) -> httpx.Response:
        key = (request.url.path, request.url.params["rev"])
        served.append(key)
        document = diffs.get(key)
        if document is None:
            return status_response(404, b'<status code="404"/>')(request)
        return xml_response(document)(request)

    for path in {path for path, _ in diffs}:
        server.route("POST", path, respond)
    return served
