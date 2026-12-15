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
- `meta_codestream`: one `link`, to `SUSE:SLE-15-SP4:GA`, no `lock`, and
  `enable` elements in its `publish` and `debuginfo` flags.

And for the GA evidence: `meta_ga` (`SUSE:SLE-15-SP4:GA`, one `link` to
`SUSE:SLE-15-SP3:Update`, `<lock><enable/></lock>`), `sourceinfo_ga`
(`curl` and `kernel-source` self-contained, `openssh` inherited from the
GA project's own link, and the error-bearing `sentinel-nonexistent-pkg`),
`meta_root_ga` (`SUSE:SLE-15:GA`, locked, without `link`),
`meta_product_update` (a product update project linked to its base
project), and `meta_error_unknown_project` (HTTP 404 `unknown_project`).

Evidence observed during the capture and not stored: the issue set at the
history checksum of the last revision equalled the one at the current
expanded `srcmd5` of source info, and without `expand=1` the same history
checksum returned no issue; each release request's `state/@when` followed
the time of the history revision that it created by 9 to 532 seconds; and
the anonymous collection search and project metadata requests received
HTTP 401 with the live `Signature` challenge (`unauthenticated` in
`responses.json`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

from tests.support.ibs_api import FIXTURE_DIR, IBSServer, status_response, xml_response

PRODUCT_RELEASE_FIXTURE_DIR: Final = FIXTURE_DIR / "product_release"
PRODUCT_RELEASE_FIXTURE_DATE: Final = "2026-12-15"

CODESTREAM: Final = "SUSE:SLE-15-SP4:Update"
GA_PROJECT: Final = "SUSE:SLE-15-SP4:GA"
ROOT_GA_PROJECT: Final = "SUSE:SLE-15:GA"
PRODUCT_UPDATE_PROJECT: Final = "SUSE:SLE-15-SP4:Update:Products:SLERT:Update"
PACKAGE: Final = "curl"
CVE: Final = "CVE-2025-11563"
ABSENT_REVISION: Final = 20
PRESENT_REVISION: Final = 23

META_FIXTURES: Final = (
    "meta_codestream",
    "meta_ga",
    "meta_root_ga",
    "meta_product_update",
)
META_ERROR_FIXTURES: Final = ("meta_error_unknown_project",)
SOURCEINFO_FIXTURES: Final = ("sourceinfo_codestream", "sourceinfo_ga")
HISTORY_FIXTURES: Final = ("history_codestream",)
DIFF_FIXTURES: Final = ("diff_history_absent", "diff_history_present")
COLLECTION_FIXTURES: Final = (
    "collection_release",
    "collection_release_limited",
    "collection_release_empty",
)
PRODUCT_RELEASE_FIXTURES: Final = (
    *META_FIXTURES,
    *META_ERROR_FIXTURES,
    *SOURCEINFO_FIXTURES,
    *HISTORY_FIXTURES,
    *DIFF_FIXTURES,
    *COLLECTION_FIXTURES,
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
