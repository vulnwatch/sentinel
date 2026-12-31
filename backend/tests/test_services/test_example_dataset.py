"""Integration tests for the example dataset loader
(backend/app/services/example_dataset.py).

Owning specifications: docs/features/platform/example-dataset.md (Loading
Rules, Service, Dataset Content) and docs/features/platform/testing-strategy.md
(Mandatory Test Scenarios > Example Dataset). The command output (step
report, messages, and exit codes) is verified by the CLI test module; this
module verifies the service.

Every expected value is transcribed literally from Dataset Content. Nothing
is imported from the loader's dataset tables, so a drift between the loader
and the specification fails here.

Each load runs in a dedicated database migrated to the head revision
(`tests/support/example_dataset.py`), from a synchronous test through its
own `asyncio.run()` (Sync Entry-Point Tests); every read uses a fresh
`NullPool` engine that is disposed on the event loop that opened it. The
shared `loaded` database is loaded once with the load instant pinned to `T`
through the `_utc_now()` clock seam, so time-relative values are asserted
exactly: `D = T.date()`, `T - n d`, and `D +/- n`.

Dedicated databases of the module: `loaded`, `empty` (the guard and the
first-operation failure, which leave it empty), and one each for the
isolation load, the three failures that commit operations, and the two
registered effects.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any, Final

import pytest
from sqlalchemy import Table, delete, func, select
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import aliased

from app.core.enums import (
    CurrentPhase,
    CVESourceSortField,
    DeliveryStatus,
    ExploitationEvidenceKind,
    ExploitationLevel,
    GitPullRequestState,
    GitPullRequestType,
    LifecyclePhase,
    MilestonePhase,
    MilestoneStatus,
    NonActionableReason,
    PackageStatus,
    ProductReleaseEvidence,
    Role,
    Severity,
    SortOrder,
    TicketAuditEventType,
    TicketIgnoreReason,
    TicketStatus,
    WorkflowType,
)
from app.core.passwords import verify_password
from app.core.permissions import get_effective_scope
from app.database import Base, register_post_commit_callback
from app.models.cna import CNA
from app.models.cna_audit_event import CNAAuditEvent
from app.models.cve import CVE
from app.models.cve_affected_version import CVEAffectedVersion
from app.models.cve_cvss_assessment import CVECVSSAssessment
from app.models.cve_cwe import CVECWE
from app.models.cve_epss_score import CVEEPSSScore
from app.models.cve_external_identifier import CVEExternalIdentifier
from app.models.cve_kev_entry import CVEKEVEntry
from app.models.cve_source import CVESource
from app.models.cve_ssvc_assessment import CVESSVCAssessment
from app.models.fetcher_audit_event import FetcherAuditEvent
from app.models.fetcher_config import FetcherConfig
from app.models.fetcher_run import FetcherRun
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ibs_request import IBSRequest
from app.models.ibs_request_action import IBSRequestAction
from app.models.ibs_request_action_track import IBSRequestActionTrack
from app.models.identity_audit_event import IdentityAuditEvent
from app.models.maintained_package import MaintainedPackage
from app.models.mixins import AuditEventMixin
from app.models.product import Product
from app.models.product_repository import ProductRepository
from app.models.setting_audit_event import SettingAuditEvent
from app.models.system_setting import SystemSetting
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.ticket_audit_event import TicketAuditEvent
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_maintainer import TicketPackageMaintainer
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.models.ticket_reference import TicketReference
from app.models.user import User
from app.models.user_role import UserRole
from app.schemas.cve import CVEAffectedVersionEntry
from app.services import (
    cve_service,
    example_dataset,
    package_service,
    ticket_mutations,
    ticket_service,
    user_service,
)
from app.services import settings as settings_service
from app.services.base_fetcher import FETCHER_REGISTRY
from app.services.cve_projection import cna_display_name
from app.services.example_dataset import (
    ExampleDatasetEffectError,
    ExampleDatasetNotEmptyError,
    ExampleDatasetProgress,
    load_example_dataset,
)
from app.services.packages.maintained_package_names import (
    search_maintained_packages,
)
from app.services.packages.maintainer_workbench import MaintainerWorkItem
from app.services.product_lifecycle import evaluate_product_lifecycle_phase
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
    register_ticket_convergence,
)
from app.services.ticket_deadlines import DueDates, TicketCurrentPhase
from app.services.ticket_severity import resolved_severity_expression
from app.services.ticket_visibility import TicketCaller
from tests.support.example_dataset import (
    dataset_database,
    dataset_engine,
    production_registries,
    session_factory,
)
from tests.support.no_outbound import DatabaseEndpoint, OutboundGuard
from tests.support.post_ingest_resolution import record_publications

pytestmark = pytest.mark.integration

# ---------------------------------------------------------------------------
# Dataset Content, transcribed from docs/features/platform/example-dataset.md
# ---------------------------------------------------------------------------

DATASET_PASSWORD: Final = "example-dataset-password"
"""Credentials."""

STEP_NAMES: Final = (
    "Users",
    "System settings",
    "Fetchers",
    "Product catalog",
    "Package names",
    "CVEs and tickets",
    "Ticket work",
)
"""Steps and Transactions."""

USERS: Final[dict[str, tuple[str, str, bool, bool, tuple[Role, ...]]]] = {
    "jdoe": ("John Doe", "john.doe@example.com", True, False, (Role.ADMIN,)),
    "asmith": (
        "Alice Smith",
        "alice.smith@example.com",
        True,
        False,
        (Role.VULNERABILITY_ANALYST,),
    ),
    "bwilson": (
        "Bob Wilson",
        "bob.wilson@example.com",
        True,
        False,
        (Role.VULNERABILITY_ANALYST,),
    ),
    "cwhite": (
        "Carol White",
        "carol.white@example.com",
        True,
        False,
        (Role.RESTRICTED_ANALYST,),
    ),
    "dbrown": ("Dave Brown", "dave.brown@example.com", True, False, ()),
    "eblack": (
        "Eve Black",
        "eve.black@example.com",
        False,
        False,
        (Role.VULNERABILITY_ANALYST,),
    ),
    "security-scanner": (
        "Security Scanner",
        "security-scanner@example.com",
        True,
        True,
        (Role.RESTRICTED_ANALYST,),
    ),
    "ghill": ("Grace Hill", "grace.hill@example.com", True, False, ()),
    "hgray": ("Hannah Gray", "hannah.gray@example.com", True, False, ()),
}
"""Users: username -> (full name, email, active, bot, roles), in creation
order. `eblack` is active until the Ticket work deactivates it."""

ROLE_WIRE: Final = {
    Role.ADMIN: "admin",
    Role.VULNERABILITY_ANALYST: "vulnerability_analyst",
    Role.RESTRICTED_ANALYST: "restricted_analyst",
}
"""The role names of the Users table, as identity events record them."""

SERVER_16: Final = "cpe:/o:example:fles:16.0"
SERVER_15_SP7: Final = "cpe:/o:example:fles:15:sp7"
LTSS_15_SP5: Final = "cpe:/o:example:fles-ltss:15:sp5"
LTSS_15_SP4: Final = "cpe:/o:example:fles-ltss:15:sp4"
SERVER_15_SP3: Final = "cpe:/o:example:fles:15:sp3"
SERVER_17: Final = "cpe:/o:example:fles:17.0"
MICRO_6_2: Final = "cpe:/o:example:fles-micro:6.2"

Offsets = tuple[int | None, int | None, int | None, int | None]

PRODUCTS: Final[
    dict[
        str,
        tuple[
            str,
            str,
            str,
            tuple[str, ...],
            Offsets | None,
            LifecyclePhase | None,
            str | None,
        ],
    ]
] = {
    SERVER_16: (
        "FLES",
        "16.0",
        "Fictional Linux Enterprise Server 16.0",
        ("SUSE:Updates:FLES:16.0:x86_64", "SUSE:Products:FLES:16.0:x86_64"),
        (-365, 1825, None, None),
        LifecyclePhase.GENERAL_SUPPORT,
        None,
    ),
    SERVER_15_SP7: (
        "FLES",
        "15-SP7",
        "Fictional Linux Enterprise Server 15 SP7",
        ("SUSE:Updates:FLES:15-SP7:x86_64",),
        (-730, 365, None, None),
        LifecyclePhase.GENERAL_SUPPORT,
        None,
    ),
    LTSS_15_SP5: (
        "FLES-LTSS",
        "15-SP5",
        "Fictional Linux Enterprise Server LTSS 15 SP5",
        ("SUSE:Updates:FLES-LTSS:15-SP5:x86_64",),
        (-1460, -365, 730, None),
        LifecyclePhase.EXTENDED_SUPPORT,
        "7.0",
    ),
    LTSS_15_SP4: (
        "FLES-LTSS",
        "15-SP4",
        "Fictional Linux Enterprise Server LTSS 15 SP4",
        ("SUSE:Updates:FLES-LTSS:15-SP4:x86_64",),
        (-1825, -730, -30, 365),
        LifecyclePhase.REACTIVE_SUPPORT,
        None,
    ),
    SERVER_15_SP3: (
        "FLES",
        "15-SP3",
        "Fictional Linux Enterprise Server 15 SP3",
        ("SUSE:Updates:FLES:15-SP3:x86_64",),
        (-2555, -1460, -365, None),
        LifecyclePhase.EOL,
        None,
    ),
    SERVER_17: (
        "FLES",
        "17.0",
        "Fictional Linux Enterprise Server 17.0",
        ("SUSE:Updates:FLES:17.0:x86_64", "SUSE:Products:FLES:17.0:x86_64"),
        (180, 2000, None, None),
        LifecyclePhase.PRE_RELEASE,
        None,
    ),
    MICRO_6_2: (
        "FLES-Micro",
        "6.2",
        "Fictional Linux Enterprise Micro 6.2",
        ("SUSE:Updates:FLES-Micro:6.2:x86_64",),
        None,
        None,
        None,
    ),
}
"""Product Catalog: CPE -> (name, version, display name, repositories,
lifecycle offsets from `D` for FCS, GS end, ES end, and RS end, phase at
`D` (`None` is unavailable), CVSS threshold)."""

MAINTAINED_PACKAGE_NAMES: Final = frozenset(
    {
        "fictional-bind",
        "fictional-curl",
        "fictional-expat",
        "fictional-glibc",
        "fictional-gzip",
        "fictional-httpd",
        "fictional-jq",
        "fictional-kernel",
        "fictional-kernel-compat",
        "fictional-kernel-firmware",
        "fictional-libarchive",
        "fictional-libidn",
        "fictional-libpng",
        "fictional-libssh",
        "fictional-libtiff",
        "fictional-libunistring",
        "fictional-libxml",
        "fictional-lz4",
        "fictional-ncurses",
        "fictional-openssh",
        "fictional-openssl",
        "fictional-pcre",
        "fictional-rsync",
        "fictional-sqlite",
        "fictional-sudo",
        "fictional-xz",
        "fictional-zlib",
        "fictional-openssl-3",
        "libfictional-openssl",
        "Fictional-ImageTool",
    }
)
"""Maintained Package Names: the 27 Ticket package names and three names
that no Ticket holds."""

NVD_VECTORS: Final = {
    "CVE-2099-0001": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0002": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "CVE-2099-0003": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0004": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "CVE-2099-0005": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    "CVE-2099-0007": (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    ),
    "CVE-2099-0009": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0010": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "CVE-2099-0011": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0012": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0013": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "CVE-2099-0014": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "CVE-2099-0015": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0016": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0017": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "CVE-2099-0018": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0019": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0020": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "CVE-2099-0021": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "CVE-2099-0022": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "CVE-2099-0023": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0024": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "CVE-2099-0025": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
}
"""CVEs: the NVD CVSS vector of every CVE that an NVD ingestion supplies."""

SUSE_VECTORS: Final = {
    "CVE-2099-0013": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "CVE-2099-0014": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "CVE-2099-0015": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0016": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "CVE-2099-0012": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVE-2099-0024": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "CVE-2099-0025": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
}
"""CVEs: the SUSE assessments."""

CWES: Final = {
    "CVE-2099-0001": "CWE-787",
    "CVE-2099-0002": "CWE-79",
    "CVE-2099-0003": "CWE-200",
    "CVE-2099-0009": "CWE-22",
    "CVE-2099-0011": "CWE-416",
    "CVE-2099-0013": "CWE-400",
    "CVE-2099-0014": "CWE-787",
    "CVE-2099-0016": "CWE-125",
    "CVE-2099-0018": "CWE-287",
}

CVE_IDS: Final = tuple(f"CVE-2099-{n:04d}" for n in range(1, 28))
AGED_PUBLISHED_DAYS: Final = {
    "CVE-2099-0012": 21,
    "CVE-2099-0013": 26,
    "CVE-2099-0024": 36,
    "CVE-2099-0025": 2,
}
"""Aged Tickets: the published date of the CVE of an aged Ticket, in days
before `T`; every other CVE is published `T - n` days."""
MITRE_INGESTED: Final = frozenset(
    {
        "CVE-2099-0006",
        "CVE-2099-0008",
        "CVE-2099-0009",
        "CVE-2099-0010",
        "CVE-2099-0013",
        "CVE-2099-0026",
        "CVE-2099-0027",
    }
)
"""CVEs with a MITRE ingestion (first or further), which supplies the title."""
GHSA_IDENTIFIERS: Final = {
    "CVE-2099-0009": "GHSA-8m3w-4xq7-pf2c",
    "CVE-2099-0010": "GHSA-2c4f-7h9j-mqrv",
}
"""CVEs: the external identifier of every GHSA ingestion."""
OSV_INGESTED: Final = frozenset({"CVE-2099-0009"})
"""CVEs: the CVEs with an OSV ingestion."""

ENTRY_FIELDS: Final = (
    "vendor",
    "product",
    "package_url",
    "collection_url",
    "package_name",
    "repo",
    "program_files",
    "cpe",
    "ecosystem",
    "default_status",
    "version",
    "version_type",
    "version_end",
    "version_end_inclusive",
    "status",
)
"""The fields of an affected-version entry (cve-tracking.md,
CVEAffectedVersionEntry), in the order of the tuples below."""
TAR_PACKAGE: Final = "fictional-tar"
TAR_REPO: Final = "https://git.example.com/fictional-tar"
TAR_CNA: Final = (
    "Example",
    "fictional-tar",
    None,
    "https://packages.example.com",
    "fictional-tar",
    TAR_REPO,
    ("src/extract.c", "src/names.c"),
    "cpe:2.3:a:example:fictional-tar:*:*:*:*:*:*:*:*",
    None,
    "unaffected",
)
TAR_ADP: Final = (
    "example",
    "fictional_tar",
    None,
    None,
    None,
    None,
    None,
    "cpe:2.3:a:example:fictional_tar:*:*:*:*:*:*:*:*",
    None,
    "unknown",
)
AFFECTED_VERSIONS_0009: Final = {
    # (scope, (vendor, product, package URL, collection URL, package name,
    # repository, program files, CPE, ecosystem, default status), version,
    # version type, version end, end inclusive, status)
    ("cna", TAR_CNA, "1.0", "semver", "1.5", False, "affected"),
    ("cna", TAR_CNA, "1.5", "semver", None, None, "unaffected"),
    ("adp:CISA-ADP", TAR_ADP, "1.0", "custom", "1.4.2", True, "affected"),
    ("adp:CISA-ADP", TAR_ADP, "2.0.0-rc1", "custom", None, None, "unknown"),
    (
        "ghsa",
        (None, TAR_PACKAGE, None, None, TAR_PACKAGE, TAR_REPO, None, None, "npm", None),
        "1.0.0",
        None,
        "1.5.0",
        False,
        None,
    ),
    (
        "osv",
        (None, None, None, None, None, TAR_REPO, None, None, None, None),
        "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
        "git",
        "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c",
        False,
        None,
    ),
    (
        "osv",
        (
            None,
            TAR_PACKAGE,
            "pkg:npm/fictional-tar",
            None,
            TAR_PACKAGE,
            None,
            None,
            None,
            "npm",
            None,
        ),
        "1.0.0",
        None,
        "1.5.0",
        False,
        None,
    ),
}
"""CVEs, Affected Versions: the entries of the four scopes of
`CVE-2099-0009`."""
LARGE_SCOPE: Final = {
    f"2.{minor}.{patch}" for minor in range(5) for patch in range(100)
}
"""CVEs, Affected Versions: the versions of the generated `cna` scope of
`CVE-2099-0013`."""

REJECTED_CVES: Final = frozenset({"CVE-2099-0008", "CVE-2099-0027"})
"""CVEs: the CVEs whose MITRE ingestion supplies the state `REJECTED`,
rejected at `T - 2d`."""

CNAS: Final = {
    "00000000-0000-4000-8000-0000000000a1": "example",
    "00000000-0000-4000-8000-0000000000a2": "fictional-plugins",
    "00000000-0000-4000-8000-0000000000a3": None,
}
"""CNAs: `org_id` -> short name; the third has none."""
CNA_METADATA: Final = {
    "00000000-0000-4000-8000-0000000000a1": (
        "Example Corporation",
        ["Vendor"],
        "Example Corporation products only.",
    ),
    "00000000-0000-4000-8000-0000000000a2": (
        "Fictional Plugin Foundation",
        ["Open Source", "Researcher"],
        "Plugins of the fictional plugin directory.\n"
        "Plugin list: https://plugins.example.com",
    ),
    "00000000-0000-4000-8000-0000000000a3": (None, [], None),
}
"""CNAs: `org_id` -> organization name, types, and scope that step 8 of
`CVEs and tickets` writes; the third CNA has no short name and none."""
CNA_OF: Final = {
    "CVE-2099-0006": "00000000-0000-4000-8000-0000000000a2",
    "CVE-2099-0008": "00000000-0000-4000-8000-0000000000a1",
    "CVE-2099-0009": "00000000-0000-4000-8000-0000000000a1",
    "CVE-2099-0010": "00000000-0000-4000-8000-0000000000a1",
    "CVE-2099-0013": "00000000-0000-4000-8000-0000000000a3",
    "CVE-2099-0026": "00000000-0000-4000-8000-0000000000a2",
    "CVE-2099-0027": "00000000-0000-4000-8000-0000000000a1",
}
"""CNAs: the CNA that each MITRE ingestion supplies as the owner of its
record; every other CVE has none."""
CNAS_UNDER_POLICY: Final = frozenset({"00000000-0000-4000-8000-0000000000a2"})
"""CNAs: `fictional-plugins` is under the auto-ignore policy; `example` was
enabled and disabled, and the unnamed CNA was never changed."""
CNA_AUDIT_EVENTS: Final = [
    (
        "auto_ignore_enabled",
        "00000000-0000-4000-8000-0000000000a1",
        "jdoe",
        None,
        None,
        {"cna_name": "Example Corporation"},
    ),
    (
        "auto_ignore_disabled",
        "00000000-0000-4000-8000-0000000000a1",
        "jdoe",
        None,
        None,
        {"cna_name": "Example Corporation"},
    ),
    (
        "auto_ignore_enabled",
        "00000000-0000-4000-8000-0000000000a2",
        "jdoe",
        None,
        None,
        {"cna_name": "Fictional Plugin Foundation"},
    ),
]
"""Audit Trails, CNA: `(event_type, org_id, actor, old_value, new_value,
detail)` in the order of the operations of step 8."""

EPSS: Final = {
    "CVE-2099-0001": (0.94, 0.99),
    "CVE-2099-0002": (0.12, 0.85),
    "CVE-2099-0007": (0.45, 0.97),
    "CVE-2099-0010": (0.38, 0.96),
    "CVE-2099-0018": (0.31, 0.92),
}
"""EPSS: score and percentile, each assessed `D - 1`."""

NVD_FETCHER: Final = "sync_nvd_cves"
GHSA_FETCHER: Final = "sync_ghsa_advisories"
RUN_ERROR_DETAIL: Final = (
    "Server error '503 Service Unavailable' for url "
    "'https://nvd.example.com/rest/json/cves/2.0'"
)
EARLIER_RUNS: Final = [
    (NVD_FETCHER, 48, 30, "success", None, None, None),
    (
        NVD_FETCHER,
        24,
        12,
        "failure",
        "NVD API returned HTTP 503",
        RUN_ERROR_DETAIL,
        "Traceback (most recent call last):\n"
        '  File "fictional_nvd_fetcher.py", line 1, in execute\n'
        "FetcherError: NVD API returned HTTP 503\n",
    ),
    (GHSA_FETCHER, 6, 20, "success", None, None, None),
]
"""Fetcher Runs and CVE Source Records: the earlier runs as (fetcher, hours
before `T`, duration in seconds, status, error message, error detail, error
traceback)."""

CRITICAL, HIGH, MEDIUM = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM
LOW, NONE = Severity.LOW, Severity.NONE
NEW, ANALYSIS, ANALYZED = TicketStatus.NEW, TicketStatus.ANALYSIS, TicketStatus.ANALYZED
RESOLVED, IGNORED = TicketStatus.RESOLVED, TicketStatus.IGNORED
DUPLICATED = TicketStatus.DUPLICATED

TICKETS: Final[
    dict[int, tuple[str | None, TicketStatus, str | None, bool, Severity | None]]
] = {
    1: ("CVE-2099-0001", NEW, None, False, CRITICAL),
    2: ("CVE-2099-0002", NEW, None, False, HIGH),
    3: ("CVE-2099-0003", NEW, None, False, MEDIUM),
    4: ("CVE-2099-0004", NEW, None, False, LOW),
    5: ("CVE-2099-0005", NEW, None, False, NONE),
    6: ("CVE-2099-0006", NEW, None, False, None),
    7: ("CVE-2099-0007", NEW, None, False, CRITICAL),
    8: ("CVE-2099-0008", IGNORED, None, False, None),
    9: ("CVE-2099-0009", ANALYSIS, None, False, HIGH),
    10: ("CVE-2099-0010", NEW, None, False, MEDIUM),
    11: ("CVE-2099-0011", ANALYSIS, "bwilson", False, HIGH),
    12: ("CVE-2099-0012", ANALYZED, "asmith", False, HIGH),
    13: ("CVE-2099-0013", ANALYZED, "asmith", False, HIGH),
    14: ("CVE-2099-0014", RESOLVED, "asmith", False, HIGH),
    15: ("CVE-2099-0015", RESOLVED, "bwilson", False, MEDIUM),
    16: ("CVE-2099-0016", RESOLVED, "asmith", False, MEDIUM),
    17: ("CVE-2099-0017", IGNORED, "eblack", False, MEDIUM),
    18: ("CVE-2099-0018", ANALYSIS, "asmith", True, CRITICAL),
    19: ("CVE-2099-0019", ANALYSIS, "bwilson", True, HIGH),
    # `cwhite`, a non-bot restricted analyst, is eligible to be the assignee
    # of the non-confidential Ticket it creates (rbac.md, Business Rule 10).
    20: ("CVE-2099-0020", ANALYSIS, "cwhite", False, MEDIUM),
    21: (None, ANALYSIS, "asmith", False, HIGH),
    22: (None, DUPLICATED, "bwilson", False, None),
    23: ("CVE-2099-0021", NEW, None, False, LOW),
    24: ("CVE-2099-0022", NEW, None, False, HIGH),
    25: ("CVE-2099-0023", IGNORED, "asmith", False, MEDIUM),
    26: ("CVE-2099-0024", ANALYZED, "bwilson", False, HIGH),
    27: ("CVE-2099-0025", ANALYZED, "asmith", True, HIGH),
    # Ignored by the auto-ignore policy of its CNA (CNAs).
    28: ("CVE-2099-0026", IGNORED, None, False, None),
    # Made non-confidential after its embargo, keeping its coordinated
    # release date (Embargoes).
    29: (None, ANALYSIS, "asmith", False, MEDIUM),
    # Without a CVE, with an AFFECTED track and an eligible Product.
    30: (None, ANALYZED, "asmith", False, HIGH),
    # Its CVE is rejected after the Ticket left `New`.
    31: ("CVE-2099-0027", ANALYSIS, "bwilson", False, None),
    # Repointed to SNTL-21 when its target SNTL-22 is marked as a duplicate.
    32: (None, DUPLICATED, "bwilson", False, None),
}
"""Tickets: `SNTL-n` -> (CVE, status, assignee, confidential, resolved
severity; `None` is unresolved)."""

IGNORE_REASONS: Final[dict[int, tuple[TicketIgnoreReason, str | None]]] = {
    8: (TicketIgnoreReason.CVE_REJECTED, None),
    17: (TicketIgnoreReason.NOT_SHIPPED, "eblack"),
    25: (TicketIgnoreReason.OTHER, "asmith"),
    28: (TicketIgnoreReason.CNA_POLICY, None),
}
"""The `Ignored` Tickets: `SNTL-n` -> (ignore reason, actor of the ignore;
`None` is a system ignore: of a rejected CVE, or of the CNA policy)."""
SYSTEM_IGNORE_COMMENTS: Final = {
    TicketIgnoreReason.CVE_REJECTED: "CVE rejected",
    TicketIgnoreReason.CNA_POLICY: "CNA auto-ignore policy",
}
"""The comment of each system ignore (ticket-audit-log.md, Canonical
Automatic Comment Vocabulary); a user's ignore has none."""

PRIORITIES: Final[
    dict[
        int,
        tuple[
            str, tuple[tuple[str, float | int | str], ...], str, tuple[str, str] | None
        ],
    ]
] = {
    1: ("kev", (("kev", -2),), "P1", None),
    7: ("likely", (("epss_percentile", 0.97),), "P2", None),
    10: (
        "likely",
        (("ssvc_exploitation", "poc"), ("epss_percentile", 0.96)),
        "P3",
        None,
    ),
    12: ("unknown", (), "P3", ("P1", "bwilson")),
    13: ("active", (("ssvc_exploitation", "active"),), "P1", ("P3", "asmith")),
}
"""Priorities: the Tickets with deciding evidence or an override, `SNTL-n` ->
(exploitation level, deciding evidence as (kind, value), automatic priority,
override and its setter). The value of `kev` is its date added in days from
`D`."""

UNKNOWN_PRIORITIES: Final[dict[Severity | None, str | None]] = {
    CRITICAL: "P2",
    HIGH: "P3",
    MEDIUM: "P4",
    LOW: "P4",
    NONE: "P4",
    None: None,
}
"""Priorities: the automatic and effective priority of every other Ticket,
the `unknown` cell of its severity."""

AGED: Final = {7: 5, 12: 20, 13: 25, 26: 35, 27: 12}
"""Aged Tickets: `SNTL-n` -> age in days."""

OVERDUE: Final = {"triage": {7}, "submission": {12}, "um": {13}, "qa": {26, 27}}
"""Aged Tickets: the Tickets that each `overdue` value lists after the load,
each also the Ticket's current phase, past due."""

COORDINATED_RELEASE_DAYS: Final = {18: 14, 27: -2, 29: 21}
"""Tickets and Aged Tickets: `SNTL-n` -> coordinated release date in days
from `T`."""

TICKET_TEXTS: Final[dict[int, tuple[str | None, str | None]]] = {
    18: (
        "Fictional authentication bypass in fictional-openssh",
        "Reported privately by a fictional researcher; coordinated on a "
        "fictional distribution list.",
    ),
    21: (
        "Fictional heap overflow in fictional-lz4",
        "Reported on a fictional upstream issue tracker before any CVE was requested.",
    ),
    22: (
        None,
        "Reported a second time by a fictional partner; tracked in SNTL-21.",
    ),
    31: ("Fictional race condition in fictional-sudo", None),
}
"""Tickets and Ticket work: `SNTL-n` -> the Ticket's own (title,
description) after the load; every other Ticket has neither."""

SHARES: Final = {"triage": 10, "submission": 60, "um": 70, "qa": 100, "release": 100}
"""ticket-deadlines.md, Phase Shares: the cumulative milestone of each due
date, in percent of the deadline window."""

GIT_16: Final = "SUSE:FLFO:16.0"
SP7_UPDATE: Final = "SUSE:FLES-15-SP7:Update"
SP5_UPDATE: Final = "SUSE:FLES-15-SP5:Update"
SP4_UPDATE: Final = "SUSE:FLES-15-SP4:Update"
SP3_UPDATE: Final = "SUSE:FLES-15-SP3:Update"
MICRO_6_2_UPDATE: Final = "SUSE:FLES-Micro-6.2:Update"
GIT, IBS = WorkflowType.GIT, WorkflowType.IBS
AFFECTED, FIXED = PackageStatus.AFFECTED, PackageStatus.FIXED
P_PENDING, P_IN_PROGRESS = DeliveryStatus.PENDING, DeliveryStatus.IN_PROGRESS
P_RELEASED = DeliveryStatus.RELEASED

ADVISORY_RELEASE: Final = ProductReleaseEvidence.ADVISORY.value
TRACK_RELEASE: Final = ProductReleaseEvidence.TRACK_RELEASE.value
PRODUCT_GA_RELEASE: Final = ProductReleaseEvidence.PRODUCT_GA.value
GA_RELEASE: Final = ProductReleaseEvidence.CODESTREAM_GA.value
SHIPPED_BUILD_RELEASE: Final = ProductReleaseEvidence.SHIPPED_BUILD.value
SHIPPED_CHANGELOG_RELEASE: Final = ProductReleaseEvidence.SHIPPED_CHANGELOG.value

TrackKey = tuple[int, str, str]
"""(SNTL number, package, track reference)."""

RELEASED_DAYS_AGO: Final[dict[tuple[TrackKey, str], int]] = {
    ((14, "fictional-libxml", SP7_UPDATE), SERVER_15_SP7): 2,
    ((14, "fictional-libxml", SP7_UPDATE), LTSS_15_SP5): 3,
    ((26, "fictional-libidn", GIT_16), MICRO_6_2): 22,
}
"""Tickets, `SNTL-14` and `SNTL-26`: the `released_at` of each occurrence
released with a time, in days before `T` (on `SNTL-14` the advisory at
`T - 2d` and the track release of `900003` at its acceptance time
`T - 3d`; on `SNTL-26` the advisory `SUSE-FLES-Micro-6.2-1` at `T - 22d`).
Every other occurrence is not released or has `product_ga`,
`codestream_ga`, `shipped_build`, or `shipped_changelog` evidence, which
have no time."""

SNTL_11_MORE_PACKAGES: Final = (
    "fictional-expat",
    "fictional-gzip",
    "fictional-jq",
    "fictional-libpng",
    "fictional-libssh",
    "fictional-libtiff",
    "fictional-ncurses",
    "fictional-pcre",
    "fictional-rsync",
    "fictional-sqlite",
    "fictional-xz",
)
"""Packages, Tracks, and Maintainers: the packages that `SNTL-11` holds
after `fictional-curl`."""

TRACKS: Final[
    dict[
        TrackKey,
        tuple[WorkflowType, PackageStatus, DeliveryStatus, dict[str, tuple[bool, str]]],
    ]
] = {
    (11, "fictional-curl", GIT_16): (
        GIT,
        AFFECTED,
        P_PENDING,
        {SERVER_16: (True, ""), MICRO_6_2: (True, "")},
    ),
    (11, "fictional-curl", SP7_UPDATE): (
        IBS,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {SERVER_15_SP7: (True, "")},
    ),
    **{
        (11, name, GIT_16): (
            GIT,
            PackageStatus.ANALYSIS,
            P_PENDING,
            {SERVER_16: (True, "")},
        )
        for name in SNTL_11_MORE_PACKAGES
    },
    (12, "fictional-openssl", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_PENDING,
        {SERVER_15_SP7: (True, "")},
    ),
    (12, "fictional-zlib", GIT_16): (
        GIT,
        AFFECTED,
        P_IN_PROGRESS,
        {SERVER_16: (True, ""), MICRO_6_2: (True, "")},
    ),
    (13, "fictional-httpd", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_IN_PROGRESS,
        {SERVER_15_SP7: (True, "")},
    ),
    (14, "fictional-libxml", SP7_UPDATE): (
        IBS,
        FIXED,
        P_RELEASED,
        {
            SERVER_15_SP7: (True, ADVISORY_RELEASE),
            LTSS_15_SP5: (True, TRACK_RELEASE),
            SERVER_17: (True, PRODUCT_GA_RELEASE),
        },
    ),
    (14, "fictional-libxml", MICRO_6_2_UPDATE): (
        IBS,
        FIXED,
        P_PENDING,
        {MICRO_6_2: (True, GA_RELEASE)},
    ),
    (15, "fictional-sudo", GIT_16): (
        GIT,
        PackageStatus.NOT_AFFECTED,
        P_PENDING,
        {SERVER_16: (True, ""), MICRO_6_2: (True, "")},
    ),
    (15, "fictional-sudo", SP4_UPDATE): (
        IBS,
        PackageStatus.WONT_FIX,
        P_PENDING,
        {LTSS_15_SP4: (False, "")},
    ),
    (15, "fictional-sudo", SP5_UPDATE): (
        IBS,
        AFFECTED,
        P_PENDING,
        {LTSS_15_SP5: (False, "")},
    ),
    (16, "fictional-kernel", SP5_UPDATE): (
        IBS,
        AFFECTED,
        P_PENDING,
        {LTSS_15_SP5: (False, ""), SERVER_15_SP7: (True, "")},
    ),
    (16, "fictional-kernel", SP3_UPDATE): (
        IBS,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {SERVER_15_SP3: (True, "")},
    ),
    (16, "fictional-kernel", SP4_UPDATE): (
        IBS,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {LTSS_15_SP4: (False, "")},
    ),
    (16, "fictional-kernel-firmware", SP7_UPDATE): (
        IBS,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {SERVER_15_SP7: (True, "")},
    ),
    (16, "fictional-kernel-compat", SP3_UPDATE): (
        IBS,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {SERVER_15_SP3: (True, "")},
    ),
    (18, "fictional-openssh", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_IN_PROGRESS,
        {SERVER_15_SP7: (True, "")},
    ),
    (22, "fictional-lz4", GIT_16): (
        GIT,
        PackageStatus.ANALYSIS,
        P_PENDING,
        {SERVER_16: (True, "")},
    ),
    (26, "fictional-glibc", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_IN_PROGRESS,
        {SERVER_15_SP7: (True, "")},
    ),
    (26, "fictional-libidn", GIT_16): (
        GIT,
        FIXED,
        P_RELEASED,
        {SERVER_16: (True, SHIPPED_BUILD_RELEASE), MICRO_6_2: (True, ADVISORY_RELEASE)},
    ),
    (26, "fictional-libunistring", GIT_16): (
        GIT,
        FIXED,
        P_PENDING,
        {SERVER_16: (True, SHIPPED_CHANGELOG_RELEASE)},
    ),
    (27, "fictional-bind", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_IN_PROGRESS,
        {SERVER_15_SP7: (True, "")},
    ),
    (30, "fictional-libarchive", SP7_UPDATE): (
        IBS,
        AFFECTED,
        P_PENDING,
        {SERVER_15_SP7: (True, "")},
    ),
}
"""Packages, Tracks, and Maintainers: track -> (workflow, status, delivery,
Products as CPE -> (eligible, the recorded `release_evidence` or "" for
unreleased))."""

EXCLUDED_PACKAGES: Final = frozenset({(16, "fictional-kernel-firmware")})
EXCLUDED_TRACKS: Final = frozenset({(16, "fictional-kernel", SP4_UPDATE)})
EXCLUDED_PRODUCTS: Final = frozenset(
    {((16, "fictional-kernel", SP5_UPDATE), SERVER_15_SP7)}
)
"""Packages, Tracks, and Maintainers: the records with `deleted_at` set, by
the exclusions of `asmith`; no other record has it."""
OVERRIDDEN_PRODUCTS: Final = frozenset(
    {((16, "fictional-kernel", SP5_UPDATE), LTSS_15_SP5)}
)
"""Packages, Tracks, and Maintainers: the occurrences whose eligibility
`asmith` set by hand."""

Reasons = dict[str, str | None]
SNTL_16_TREE: Final[
    dict[str, tuple[str | None, dict[str, tuple[str | None, Reasons]]]]
] = {
    "fictional-kernel": (
        None,
        {
            SP5_UPDATE: (
                None,
                {LTSS_15_SP5: None, SERVER_15_SP7: "product_excluded"},
            ),
            SP3_UPDATE: ("no_actionable_products", {SERVER_15_SP3: "eol"}),
            SP4_UPDATE: ("track_excluded", {LTSS_15_SP4: "track_excluded"}),
        },
    ),
    "fictional-kernel-firmware": (
        "package_excluded",
        {SP7_UPDATE: ("package_excluded", {SERVER_15_SP7: "package_excluded"})},
    ),
    "fictional-kernel-compat": (
        "no_actionable_tracks",
        {SP3_UPDATE: ("no_actionable_products", {SERVER_15_SP3: "eol"})},
    ),
}
"""Packages, Tracks, and Maintainers: the `non_actionable_reason` of every
level of the package tree of `SNTL-16`, package -> (reason, track -> (reason,
Product -> reason)); `None` is an actionable record."""

MAINTAINERS: Final = frozenset(
    {
        (11, "fictional-curl", "dbrown"),
        (12, "fictional-openssl", "dbrown"),
        (12, "fictional-openssl", "ghill"),
        (12, "fictional-zlib", "ghill"),
        (13, "fictional-httpd", "dbrown"),
        (14, "fictional-libxml", "dbrown"),
        (18, "fictional-openssh", "dbrown"),
        (26, "fictional-glibc", "ghill"),
    }
)
"""Packages, Tracks, and Maintainers: (SNTL number, package, maintainer)."""

MI, MR = "maintenance_incident", "maintenance_release"
BRANCHES: Final = "SUSE:FLES-15-SP7:Branches"

IBS_REQUESTS: Final[dict[int, tuple[str, int, int, str, int]]] = {
    900000: (MI, 13, 20, "declined", 18),
    900001: (MI, 13, 5, "review", 4),
    900002: (MI, 14, 12, "accepted", 10),
    900003: (MR, 14, 6, "accepted", 3),
    900004: (MI, 18, 9, "accepted", 8),
    900005: (MR, 18, 2, "new", 2),
    900006: (MI, 26, 30, "accepted", 27),
    900007: (MR, 26, 20, "review", 19),
    900008: (MI, 27, 11, "accepted", 8),
    900009: (MR, 27, 7, "review", 6),
}
"""IBS Requests: number -> (type, SNTL number, upstream created in days
before `T`, final state, upstream update of the final state in days before
`T`, from the last observation that holds the request)."""

GIT_PULL_REQUESTS: Final[
    dict[tuple[str, int], tuple[str, int, str, int, str, int | None]]
] = {
    ("fictional-pool/fictional-zlib", 21): (
        "package",
        12,
        "fictional-zlib",
        2,
        "open",
        None,
    ),
    ("fictional-pool/fictional-libidn", 22): (
        "package",
        26,
        "fictional-libidn",
        30,
        "merged",
        22,
    ),
    ("fictional-products/FLFO", 901): (
        "codestream",
        26,
        "fictional-libidn",
        28,
        "closed",
        25,
    ),
    ("fictional-products/FLFO", 902): (
        "codestream",
        26,
        "fictional-libidn",
        25,
        "merged",
        22,
    ),
}
"""Git Pull Requests: (repository, number) -> (type, SNTL number, package,
opened in days before `T`, final state, merged or closed in days before
`T`). Every row belongs to the `SUSE:FLFO:16.0` track of its package."""

GIT_FIX_EVIDENCE_COUNTS: Final[dict[tuple[int, str], int | None]] = {
    (12, "fictional-zlib"): None,
    (26, "fictional-libidn"): 1,
}
"""Git Pull Requests: the last observation of `SNTL-26` proves the fix
while `jdoe` had already set its track to `FIXED`, so the detector records
its fix count; the open pull request of `SNTL-12` proves none
(git-track-release-detection.md, Fix Evidence Count)."""

IBS_ACTIONS: Final[
    dict[
        int,
        tuple[
            str,
            str,
            str,
            str | None,
            str | None,
            str | None,
            str,
            str,
            int | None,
            str | None,
            str | None,
        ],
    ]
] = {
    900000: (
        MI,
        BRANCHES,
        "fictional-httpd.SUSE_FLES-15-SP7_Update",
        None,
        None,
        SP7_UPDATE,
        "fictional-httpd",
        SP7_UPDATE,
        None,
        None,
        None,
    ),
    900001: (
        MI,
        BRANCHES,
        "fictional-httpd.SUSE_FLES-15-SP7_Update",
        None,
        None,
        SP7_UPDATE,
        "fictional-httpd",
        SP7_UPDATE,
        None,
        None,
        None,
    ),
    900002: (
        MI,
        BRANCHES,
        "fictional-libxml.SUSE_FLES-15-SP7_Update",
        "SUSE:Maintenance:90001",
        "fictional-libxml.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-libxml",
        SP7_UPDATE,
        90001,
        "1",
        "00000000000000000000000000900002",
    ),
    900003: (
        MR,
        "SUSE:Maintenance:90001",
        "fictional-libxml.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-libxml.90001",
        None,
        "fictional-libxml",
        SP7_UPDATE,
        90001,
        "1",
        "00000000000000000000000000900003",
    ),
    900004: (
        MI,
        BRANCHES,
        "fictional-openssh.SUSE_FLES-15-SP7_Update",
        "SUSE:Maintenance:90002",
        "fictional-openssh.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-openssh",
        SP7_UPDATE,
        90002,
        "1",
        "00000000000000000000000000900004",
    ),
    900005: (
        MR,
        "SUSE:Maintenance:90002",
        "fictional-openssh.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-openssh.90002",
        None,
        "fictional-openssh",
        SP7_UPDATE,
        90002,
        None,
        None,
    ),
    900006: (
        MI,
        BRANCHES,
        "fictional-glibc.SUSE_FLES-15-SP7_Update",
        "SUSE:Maintenance:90003",
        "fictional-glibc.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-glibc",
        SP7_UPDATE,
        90003,
        "1",
        "00000000000000000000000000900006",
    ),
    900007: (
        MR,
        "SUSE:Maintenance:90003",
        "fictional-glibc.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-glibc.90003",
        None,
        "fictional-glibc",
        SP7_UPDATE,
        90003,
        None,
        None,
    ),
    900008: (
        MI,
        BRANCHES,
        "fictional-bind.SUSE_FLES-15-SP7_Update",
        "SUSE:Maintenance:90004",
        "fictional-bind.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-bind",
        SP7_UPDATE,
        90004,
        "1",
        "00000000000000000000000000900008",
    ),
    900009: (
        MR,
        "SUSE:Maintenance:90004",
        "fictional-bind.SUSE_FLES-15-SP7_Update",
        SP7_UPDATE,
        "fictional-bind.90004",
        None,
        "fictional-bind",
        SP7_UPDATE,
        90004,
        None,
        None,
    ),
}
"""IBS Requests: the one action of each request as (type, source project,
source package, target project, target package, target release project,
logical package, codestream, incident, accepted revision, accepted
checksum)."""

REFERENCES: Final = {
    (
        1,
        "https://www.example.com/advisories/CVE-2099-0001",
        None,
        "advisory",
        "sync_nvd_cves",
    ),
    (
        1,
        "https://git.example.com/fictional-lib/commit/0123abc",
        None,
        "patch",
        "sync_nvd_cves",
    ),
    (
        10,
        "https://scanner.example.com/findings/CVE-2099-0010",
        "Fictional scanner finding",
        "issue",
        "manual",
    ),
    (
        12,
        "https://bugzilla.example.com/show_bug.cgi?id=1000012",
        "Fictional bug report",
        "issue",
        "manual",
    ),
    (
        12,
        "https://advisories.example.com/fictional-openssl/2099-0012",
        "Fictional advisory",
        "advisory",
        "manual",
    ),
}
"""References: (SNTL number, URL, title, type, source). The automatic types
follow the upstream tags (ticket-references.md, CVE Source Tag Mapping)."""

ATTRIBUTED_TICKET_EVENTS: Final = frozenset(
    {
        # Tickets, "Created by": ingestion (system) or the manual creator.
        *((n, "ticket_created", None) for n in (*range(1, 18), 23, 24, 25, 26, 28)),
        (18, "ticket_created", "asmith"),
        (19, "ticket_created", "bwilson"),
        (20, "ticket_created", "cwhite"),
        (20, "assignment", "cwhite"),
        (21, "ticket_created", "asmith"),
        (22, "ticket_created", "bwilson"),
        (27, "ticket_created", "asmith"),
        (18, "title_changed", "asmith"),
        (18, "description_changed", "asmith"),
        (21, "title_changed", "asmith"),
        (21, "description_changed", "asmith"),
        (18, "coordinated_release_changed", "asmith"),
        # Ticket work: the direct event of each operation, by its actor.
        (9, "assignment", "eblack"),
        (9, "assignment", None),  # the unassignment of the deactivation
        (10, "reference_added", "security-scanner"),
        (11, "package_added", "bwilson"),
        (11, "track_status_changed", "bwilson"),
        (12, "assignment", "bwilson"),
        (12, "priority_changed", "bwilson"),
        (12, "reference_added", "asmith"),
        (12, "reference_url_changed", "asmith"),
        (12, "reference_type_changed", "asmith"),
        (12, "reference_title_changed", "asmith"),
        (12, "reference_description_changed", "asmith"),
        (12, "reference_deleted", "asmith"),
        (12, "package_added", "asmith"),
        (12, "track_status_changed", "asmith"),
        (12, "cvss_assessment_changed", "asmith"),
        (13, "package_added", "asmith"),
        (13, "track_status_changed", "asmith"),
        (13, "cvss_assessment_changed", "asmith"),
        (13, "priority_changed", "asmith"),
        (14, "package_added", "asmith"),
        (14, "track_status_changed", "asmith"),
        (14, "cvss_assessment_changed", "asmith"),
        (14, "track_status_changed", None),  # track release detection
        (14, "product_released", None),  # Product release detection
        (15, "package_added", "bwilson"),
        (15, "track_status_changed", "bwilson"),
        (15, "cvss_assessment_changed", "bwilson"),
        (15, "product_eligibility_changed", None),  # the CVSS chain
        (16, "package_added", "asmith"),
        (16, "track_status_changed", "asmith"),
        (16, "track_excluded", "asmith"),
        (16, "product_excluded", "asmith"),
        (16, "package_excluded", "asmith"),
        (16, "package_restored", "asmith"),
        (16, "track_restored", "asmith"),
        (16, "product_restored", "asmith"),
        (16, "cvss_assessment_changed", "asmith"),
        (16, "product_eligibility_changed", None),  # the CVSS chain
        (16, "product_eligibility_changed", "asmith"),  # the override
        (17, "status_change", "eblack"),
        (25, "assignment", "asmith"),  # auto-assignment of the ignore
        (25, "status_change", "asmith"),
        (18, "package_added", "asmith"),
        (18, "track_status_changed", "asmith"),
        (18, "access_grant_added", "asmith"),
        (18, "access_grant_removed", "asmith"),
        (19, "confidentiality_changed", "bwilson"),
        (21, "title_changed", "bwilson"),
        (22, "package_added", "bwilson"),
        (22, "duplicate_set", "bwilson"),
        (22, "description_changed", "bwilson"),
        (26, "assignment", "bwilson"),  # auto-assignment of the package addition
        (26, "package_added", "bwilson"),
        (26, "track_status_changed", "bwilson"),
        (26, "cvss_assessment_changed", "bwilson"),
        (26, "track_status_changed", "jdoe"),  # FIXED with admin_ticket_ops
        (26, "product_released", None),  # Git Product release detection
        (27, "package_added", "asmith"),
        (27, "track_status_changed", "asmith"),
        (27, "cvss_assessment_changed", "asmith"),
        # Aged Tickets: the coordinated release date set after the aging.
        (27, "coordinated_release_changed", "asmith"),
        (29, "ticket_created", "asmith"),
        (29, "coordinated_release_changed", "asmith"),
        (29, "confidentiality_changed", "asmith"),
        (30, "ticket_created", "asmith"),
        (30, "package_added", "asmith"),
        (30, "track_status_changed", "asmith"),
        (31, "ticket_created", "bwilson"),
        (31, "title_changed", "bwilson"),
        (32, "ticket_created", "bwilson"),
        (32, "duplicate_set", "bwilson"),
        (32, "duplicate_target_changed", None),  # the repoint of SNTL-22's mark
        # Maintainership is system-attributed (ticket-audit-log.md).
        *((n, "package_maintainer_added", None) for n in (11, 12, 13, 14, 18, 26)),
    }
)
"""Attribution: `(SNTL number, Ticket event, actor)` that the dataset
operations produce; `None` is the system actor."""

# ---------------------------------------------------------------------------
# Coverage exception lists (testing-strategy.md, Example Dataset > Coverage)
# ---------------------------------------------------------------------------

TABLE_EXCEPTIONS: Final = frozenset(
    {
        "api_key",  # API keys are out of scope (example-dataset.md, Scope)
        "session",  # sessions are out of scope
        "track_release_checkpoint",  # IBS track release checkpoints are out of scope
    }
)

ENUM_EXCEPTIONS: Final[dict[str, frozenset[str]]] = {
    "Role": frozenset(),
    "TicketStatus": frozenset(),
    "TicketIgnoreReason": frozenset(),
    "PackageStatus": frozenset(),
    "DeliveryStatus": frozenset(),
    "WorkflowType": frozenset(),
    "GitPullRequestType": frozenset(),
    "GitPullRequestState": frozenset(),
    "Severity": frozenset(),
    "LifecyclePhase": frozenset(),
    "ExploitationLevel": frozenset(),
    "ExploitationEvidenceKind": frozenset(),
    "NonActionableReason": frozenset(),
    # Only `revert_duplicate()` creates it, and it always registers a Ticket
    # convergence effect, which Isolation excludes (example-dataset.md,
    # Audit Trails).
    "TicketAuditEventType": frozenset({"duplicate_removed"}),
}


def coverage_violations(
    universe: Iterable[str], covered: Iterable[str], exceptions: Iterable[str]
) -> list[str]:
    """The violations of one exception list, in both directions.

    An item of `universe` that is neither covered nor excepted, an excepted
    item that is covered, and an exception that names no item of `universe`
    each produce one violation.
    """
    items, present, excepted = set(universe), set(covered), set(exceptions)
    return [
        *(f"{item}: not covered" for item in sorted(items - present - excepted)),
        *(f"{item}: covered but excepted" for item in sorted(excepted & present)),
        *(f"{item}: excepted but unknown" for item in sorted(excepted - items)),
    ]


# ---------------------------------------------------------------------------
# Loads and reads
# ---------------------------------------------------------------------------


class Progress:
    """An `ExampleDatasetProgress` that records every call in order."""

    def __init__(self) -> None:
        self.events: list[tuple[str, ...]] = []

    def step_started(self, step: str) -> None:
        self.events.append(("started", step))

    def step_completed(self, step: str) -> None:
        self.events.append(("completed", step))

    def operation_committed(self) -> None:
        self.events.append(("committed",))

    @property
    def committed(self) -> int:
        return self.events.count(("committed",))

    @property
    def steps(self) -> list[tuple[str, ...]]:
        return [event for event in self.events if event != ("committed",)]


def load(url: str, progress: ExampleDatasetProgress | None = None) -> None:
    """One load of the dedicated database `url` through its own
    `asyncio.run()`."""

    async def run() -> None:
        engine = dataset_engine(url)
        try:
            await load_example_dataset(session_factory(engine), progress=progress)
        finally:
            await engine.dispose()

    asyncio.run(run())


def read[R](url: str, reader: Callable[[AsyncSession], Awaitable[R]]) -> R:
    """Run `reader` in a read session of `url` on a fresh `NullPool` engine."""

    async def run() -> R:
        engine = dataset_engine(url)
        try:
            # Closing the session discards its transaction and keeps the
            # loaded state of the returned instances.
            async with session_factory(engine)() as db:
                return await reader(db)
        finally:
            await engine.dispose()

    return asyncio.run(run())


def application_tables() -> set[str]:
    """The tables of the SQLAlchemy metadata, without the tables of
    test-only models that test support modules register on the same `Base`
    (for example `tests/support/audit_models.py`), which the migrations do
    not create."""
    test_only = {
        mapper.local_table.name
        for mapper in Base.registry.mappers
        if isinstance(mapper.local_table, Table)
        and not mapper.class_.__module__.startswith("app.")
    }
    return set(Base.metadata.tables) - test_only


async def table_counts(db: AsyncSession) -> dict[str, int]:
    """The row count of every application table."""
    counts: dict[str, int] = {}
    for name in sorted(application_tables()):
        table = Base.metadata.tables[name]
        count = await db.scalar(select(func.count()).select_from(table))
        counts[name] = int(count or 0)
    return counts


def populated(counts: dict[str, int]) -> set[str]:
    return {name for name, count in counts.items() if count > 0}


async def usernames(db: AsyncSession) -> dict[uuid.UUID, str]:
    rows = await db.execute(select(User.id, User.username))
    return dict(rows.all())


async def _caller(db: AsyncSession, username: str) -> TicketCaller:
    """The consumer caller context of a dataset user."""
    user_id = await db.scalar(select(User.id).where(User.username == username))
    assert user_id is not None
    roles = await user_service.get_user_roles(db, user_id)
    return TicketCaller.authenticated(user_id, get_effective_scope(roles))


async def setting_value(db: AsyncSession) -> str | None:
    return await db.scalar(
        select(SystemSetting.value).where(SystemSetting.key == "default_cvss_version")
    )


async def ticket_statuses(db: AsyncSession) -> dict[int, str]:
    rows = await db.execute(select(Ticket.sequence_id, Ticket.status))
    return dict(rows.all())


@dataclass(frozen=True, slots=True)
class Loaded:
    """The shared loaded database and its load instant `T`."""

    url: str
    now: datetime
    fetchers: tuple[str, ...]
    """The production fetcher registry of the load, in name order."""

    @property
    def today(self) -> date:
        return self.now.date()

    def ago(self, days: int) -> datetime:
        return self.now - timedelta(days=days)

    def day(self, offset: int | None) -> date | None:
        return None if offset is None else self.today + timedelta(days=offset)


@pytest.fixture(scope="module")
def loaded(server: URL) -> Iterator[Loaded]:
    """One complete load into a dedicated database, with `T` pinned."""
    with dataset_database(server) as url:
        with production_registries(), pytest.MonkeyPatch.context() as patch:
            fetchers = tuple(sorted(FETCHER_REGISTRY))
            now = datetime.now(UTC)
            patch.setattr(example_dataset, "_utc_now", lambda: now)
            load(url)
        yield Loaded(url, now, fetchers)


@pytest.fixture(scope="module")
def server(_engine: AsyncEngine) -> URL:
    """The URL of the shared test engine, whose PostgreSQL server holds the
    dedicated databases."""
    return _engine.url


@pytest.fixture(scope="module")
def empty(server: URL) -> Iterator[str]:
    """A migrated dedicated database that every user leaves empty."""
    with dataset_database(server) as url:
        yield url


# ---------------------------------------------------------------------------
# Load: the resulting state equals Dataset Content
# ---------------------------------------------------------------------------


class TestUsers:
    def test_users_roles_and_passwords(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[
            dict[str, tuple[str | None, str, bool, bool, str | None, uuid.UUID | None]],
            set[tuple[str, str, str, str | None]],
            dict[str, str | None],
        ]:
            names = await usernames(db)
            users = {
                user.username: (
                    user.full_name,
                    user.email,
                    user.active,
                    user.bot,
                    user.password_hash,
                    user.external_id,
                )
                for user in (await db.scalars(select(User))).all()
            }
            roles = {
                (
                    names[role.user_id],
                    role.role,
                    role.group_name,
                    None if role.assigned_by is None else names[role.assigned_by],
                )
                for role in (await db.scalars(select(UserRole))).all()
            }
            # No dataset user has a picture (example-dataset.md, Users).
            rows = await db.execute(select(User.username, User.avatar_url))
            pictures: dict[str, str | None] = dict(rows.all())
            return users, roles, pictures

        users, roles, pictures = read(loaded.url, reader)

        assert {
            name: (full_name, email, active, bot)
            for name, (full_name, email, active, bot, _, _) in users.items()
        } == {
            name: (full_name, email, active, bot)
            for name, (full_name, email, active, bot, _) in USERS.items()
        }
        assert roles == {
            (name, role.value, "_manual", None if name == "jdoe" else "jdoe")
            for name, (_, _, _, _, user_roles) in USERS.items()
            for role in user_roles
        }
        assert not any(name in {"dbrown", "ghill", "hgray"} for name, *_ in roles)
        assert pictures == dict.fromkeys(USERS)
        for name, (_, _, _, _, password_hash, external_id) in users.items():
            assert external_id is None, name
            assert password_hash is not None, name
            assert verify_password(DATASET_PASSWORD, password_hash), name

    def test_identity_events_and_actors(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> list[tuple[str, str | None, str | None, str | None, str | None, Any]]:
            names = await usernames(db)
            events = await db.scalars(
                select(IdentityAuditEvent).order_by(
                    IdentityAuditEvent.created_at, IdentityAuditEvent.id
                )
            )
            return [
                (
                    event.event_type,
                    None if event.user_id is None else names[event.user_id],
                    None
                    if event.target_user_id is None
                    else names[event.target_user_id],
                    event.old_value,
                    event.new_value,
                    event.detail,
                )
                for event in events
            ]

        events = read(loaded.url, reader)

        expected = [
            (
                "role_added",
                None if name == "jdoe" else "jdoe",
                name,
                None,
                ROLE_WIRE[role],
                None,
            )
            for name, (_, _, _, _, roles) in USERS.items()
            for role in roles
        ] + [
            ("user_created", None if name == "jdoe" else "jdoe", name, None, name, None)
            for name in USERS
        ]
        deactivation = (
            "user_deactivated",
            "jdoe",
            "eblack",
            "active",
            "inactive",
            {"reason": "example dataset"},
        )
        assert sorted(events[:-1], key=repr) == sorted(expected, key=repr)
        assert events[-1] == deactivation
        # The users are created in the order of the Users table.
        assert [e[2] for e in events if e[0] == "user_created"] == list(USERS)


def test_system_setting_and_its_events(loaded: Loaded) -> None:
    async def reader(
        db: AsyncSession,
    ) -> tuple[str | None, list[tuple[str, str | None, str, str | None, str]]]:
        names = await usernames(db)
        events = await db.scalars(
            select(SettingAuditEvent).order_by(
                SettingAuditEvent.created_at, SettingAuditEvent.id
            )
        )
        return await setting_value(db), [
            (
                event.event_type,
                None if event.user_id is None else names[event.user_id],
                event.setting_key,
                event.old_value,
                event.new_value,
            )
            for event in events
        ]

    value, events = read(loaded.url, reader)

    assert value == "3.1"
    assert events == [
        ("setting_changed", "jdoe", "default_cvss_version", "3.1", "4.0"),
        ("setting_changed", "jdoe", "default_cvss_version", "4.0", "3.1"),
    ]


def test_every_fetcher_is_disabled_with_its_event(loaded: Loaded) -> None:
    async def reader(
        db: AsyncSession,
    ) -> tuple[dict[str, bool], list[tuple[str, str, str | None, Any, Any, Any]]]:
        names = await usernames(db)
        configs = {
            config.fetcher_name: config.enabled
            for config in (await db.scalars(select(FetcherConfig))).all()
        }
        events = await db.scalars(
            select(FetcherAuditEvent).order_by(
                FetcherAuditEvent.created_at, FetcherAuditEvent.id
            )
        )
        return configs, [
            (
                event.fetcher_name,
                event.event_type,
                None if event.user_id is None else names[event.user_id],
                event.old_value,
                event.new_value,
                event.detail,
            )
            for event in events
        ]

    configs, events = read(loaded.url, reader)

    assert loaded.fetchers
    assert NVD_FETCHER in loaded.fetchers
    assert configs == dict.fromkeys(loaded.fetchers, False)
    # One `disabled` event by `jdoe` per fetcher, in ascending name order,
    # except `sync_nvd_cves`, which is disabled after its last run.
    assert events == [
        (name, "disabled", "jdoe", None, None, None)
        for name in (*(n for n in loaded.fetchers if n != NVD_FETCHER), NVD_FETCHER)
    ]


async def _runs(db: AsyncSession) -> list[FetcherRun]:
    return list(
        (
            await db.scalars(
                select(FetcherRun).order_by(FetcherRun.created_at, FetcherRun.id)
            )
        ).all()
    )


class TestFetcherRuns:
    def test_run_records(self, loaded: Loaded) -> None:
        runs = read(loaded.url, _runs)

        *earlier, last = runs
        assert [
            (
                run.fetcher_name,
                run.created_at,
                run.started_at,
                run.finished_at,
                run.duration_seconds,
                run.status,
                run.error_message,
                run.error_detail,
                run.error_traceback,
            )
            for run in earlier
        ] == [
            (
                fetcher,
                loaded.now - timedelta(hours=hours),
                loaded.now - timedelta(hours=hours),
                loaded.now - timedelta(hours=hours, seconds=-seconds),
                float(seconds),
                status,
                message,
                detail,
                traceback,
            )
            for fetcher, hours, seconds, status, message, detail, traceback in (
                EARLIER_RUNS
            )
        ]
        assert last.fetcher_name == NVD_FETCHER
        assert last.status == "partial"
        assert last.started_at is not None
        assert last.finished_at is not None
        assert last.created_at == last.started_at
        assert last.duration_seconds == (
            (last.finished_at - last.started_at).total_seconds()
        )
        assert (last.error_message, last.error_detail, last.error_traceback) == (
            None,
            None,
            None,
        )
        for run in runs:
            assert (
                run.triggered_by,
                run.triggered_by_user_id,
                run.cursor,
                run.hard_time_limit_seconds,
            ) == ("schedule", None, None, 3600), run.created_at
        assert [
            (r.items_succeeded, r.items_created, r.items_updated, r.items_failed)
            for r in runs
        ] == [(0, 0, 0, 0), (0, 0, 0, 0), (0, 0, 0, 0), (15, 15, 0, 1)]

    def test_last_nvd_run_covers_its_items_and_precedes_the_disable(
        self, loaded: Loaded
    ) -> None:
        """The last run of `sync_nvd_cves` covers the NVD ingestions of
        `CVE-2099-0001` to `CVE-2099-0017` and its failure, and ends before
        the fetcher is disabled; every earlier run precedes the load."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[list[FetcherRun], dict[str, datetime], datetime, datetime]:
            created = await db.execute(
                select(CVE.cve_id, CVESource.fetched_at)
                .join(CVE, CVE.id == CVESource.cve_id)
                .where(CVESource.source == "nvd")
            )
            disabled = await db.scalar(
                select(FetcherAuditEvent.created_at).where(
                    FetcherAuditEvent.fetcher_name == NVD_FETCHER
                )
            )
            first_disable = await db.scalar(
                select(func.min(FetcherAuditEvent.created_at))
            )
            assert disabled is not None
            assert first_disable is not None
            return await _runs(db), dict(created.all()), disabled, first_disable

        runs, nvd_fetched, disabled, first_disable = read(loaded.url, reader)

        *earlier, last = runs
        assert last.started_at is not None
        assert last.finished_at is not None
        window = [
            cve_id
            for cve_id, fetched in nvd_fetched.items()
            if last.started_at <= fetched <= last.finished_at
        ]
        assert sorted(window) == sorted(
            [*(c for c in NVD_VECTORS if int(c[-4:]) <= 17), "CVE-2099-0006"]
        )
        # The other fetchers are disabled before the run starts, and
        # `sync_nvd_cves` after it ends; the earlier runs precede both.
        assert first_disable < last.started_at
        assert last.finished_at < disabled
        for run in earlier:
            assert run.finished_at is not None
            assert run.finished_at < first_disable

    def test_cve_source_records(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> dict[tuple[str, str], tuple[str, bool]]:
            rows = await db.execute(
                select(
                    CVE.cve_id,
                    CVESource.source,
                    CVESource.status,
                    CVESource.fetched_at,
                    CVESource.first_failed_at,
                ).join(CVE, CVE.id == CVESource.cve_id)
            )
            return {
                (cve_id, source): (status, first_failed == fetched)
                for cve_id, source, status, fetched, first_failed in rows
            }

        records = read(loaded.url, reader)

        success = {
            *((cve_id, "nvd") for cve_id in NVD_VECTORS),
            *((cve_id, "mitre") for cve_id in MITRE_INGESTED),
            ("CVE-2099-0001", "kev"),
            *((cve_id, "epss") for cve_id in EPSS),
            *((cve_id, "ghsa") for cve_id in GHSA_IDENTIFIERS),
            *((cve_id, "osv") for cve_id in OSV_INGESTED),
        }
        assert records == {
            **dict.fromkeys(success, ("success", False)),
            # A failure starts its streak at its own write.
            ("CVE-2099-0006", "nvd"): ("failure", True),
            ("CVE-2099-0008", "nvd"): ("missing", False),
        }

    def test_failure_drill_down_of_the_last_nvd_run(self, loaded: Loaded) -> None:
        """fetcher-operations.md, Get Fetcher Run Detail (Failure
        drill-down): the failures within the run of its source."""

        async def reader(db: AsyncSession) -> list[str]:
            last = (await _runs(db))[-1]
            page = await cve_service.list_cve_sources(
                db,
                await _caller(db, "jdoe"),
                source="nvd",
                status="failure",
                stalled=None,
                from_date=last.started_at,
                to_date=last.finished_at,
                page=1,
                per_page=100,
                sort_by=CVESourceSortField.FETCHED_AT,
                sort_order=SortOrder.ASC,
            )
            return [item.cve_id for item in page.items]

        assert read(loaded.url, reader) == ["CVE-2099-0006"]


def test_products_lifecycle_and_thresholds(loaded: Loaded) -> None:
    async def reader(
        db: AsyncSession,
    ) -> tuple[list[Product], list[tuple[str, str, datetime]]]:
        products = list((await db.scalars(select(Product))).all())
        repositories = await db.execute(
            select(
                Product.cpe,
                ProductRepository.repo_name,
                ProductRepository.catalog_last_seen_at,
            ).join(Product, Product.id == ProductRepository.product_id)
        )
        return products, [(cpe, name, seen) for cpe, name, seen in repositories]

    products, repositories = read(loaded.url, reader)

    actual = {
        product.cpe: (
            product.name,
            product.version,
            product.display_name,
            (
                product.first_customer_ship_date,
                product.general_support_end_date,
                product.extended_support_end_date,
                product.reactive_support_end_date,
            ),
            evaluate_product_lifecycle_phase(
                evaluation_date=loaded.today,
                first_customer_ship_date=product.first_customer_ship_date,
                general_support_end_date=product.general_support_end_date,
                extended_support_end_date=product.extended_support_end_date,
                reactive_support_end_date=product.reactive_support_end_date,
            ),
            product.cvss_threshold,
            product.catalog_last_seen_at,
        )
        for product in products
    }
    assert actual == {
        cpe: (
            name,
            version,
            display_name,
            tuple(loaded.day(offset) for offset in offsets or (None,) * 4),
            phase,
            None if threshold is None else Decimal(threshold),
            loaded.now,
        )
        for cpe, (
            name,
            version,
            display_name,
            _,
            offsets,
            phase,
            threshold,
        ) in PRODUCTS.items()
    }
    # The repositories of each Product, the pool repository of `Server
    # 17.0` and the Product repository `SUSE:Products:FLES:16.0:x86_64` of
    # `Server 16.0` included, published in the snapshot at `T`.
    assert sorted(repositories) == sorted(
        (cpe, repository, loaded.now)
        for cpe, values in PRODUCTS.items()
        for repository in values[3]
    )


def test_maintained_package_names_and_their_search(loaded: Loaded) -> None:
    """Maintained Package Names: the 30 names of one snapshot, and the
    order in which the search returns the documented terms."""

    async def reader(
        db: AsyncSession,
    ) -> tuple[set[str], set[str], tuple[str, ...], tuple[str, ...]]:
        names = set((await db.scalars(select(MaintainedPackage.name))).all())
        ticket_names = set((await db.scalars(select(TicketPackage.package_name))).all())
        openssl = await search_maintained_packages(db, search="fictional-openssl")
        imagetool = await search_maintained_packages(db, search="imagetool")
        return names, ticket_names, openssl.names, imagetool.names

    names, ticket_names, openssl, imagetool = read(loaded.url, reader)

    assert names == MAINTAINED_PACKAGE_NAMES
    assert len(names) == 30
    assert names - ticket_names == {
        "fictional-openssl-3",
        "libfictional-openssl",
        "Fictional-ImageTool",
    }
    assert openssl == (
        "fictional-openssl",
        "fictional-openssl-3",
        "libfictional-openssl",
    )
    assert imagetool == ("Fictional-ImageTool",)


class TestCNAs:
    """CNAs: the rows that the MITRE ingestions create, the metadata that
    step 8 writes through `update_cna_metadata()` in place of
    `sync_mitre_cnas`, the policy that it then sets through
    `set_cna_auto_ignore()` by `jdoe`, with its CNA audit events, and the
    CNA of every CVE."""

    def test_cna_rows(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> list[CNA]:
            return list((await db.scalars(select(CNA))).all())

        cnas = {str(cna.org_id): cna for cna in read(loaded.url, reader)}

        assert {org_id: cna.short_name for org_id, cna in cnas.items()} == CNAS
        for org_id, cna in cnas.items():
            assert cna.short_name_observed_at == (
                loaded.ago(1) if CNAS[org_id] is not None else None
            ), org_id
            assert (cna.organization_name, cna.types, cna.scope) == (
                CNA_METADATA[org_id]
            ), org_id
            assert cna.auto_ignore is (org_id in CNAS_UNDER_POLICY), org_id

    def test_cna_audit_events(self, loaded: Loaded) -> None:
        """Audit Trails, CNA row: one enable and one disable for `example`,
        then one enable for `fictional-plugins`, all by `jdoe`, each with
        the display name that the metadata of step 8 already gives."""

        async def reader(db: AsyncSession) -> list[tuple[Any, ...]]:
            rows = await db.execute(
                select(
                    CNAAuditEvent.event_type,
                    CNA.org_id,
                    User.username,
                    CNAAuditEvent.old_value,
                    CNAAuditEvent.new_value,
                    CNAAuditEvent.detail,
                )
                .join(CNA, CNA.id == CNAAuditEvent.cna_id)
                .outerjoin(User, User.id == CNAAuditEvent.user_id)
                .order_by(CNAAuditEvent.id)
            )
            return [
                (event_type, str(org_id), username, old, new, detail)
                for event_type, org_id, username, old, new, detail in rows.all()
            ]

        assert read(loaded.url, reader) == CNA_AUDIT_EVENTS

    def test_display_names(self, loaded: Loaded) -> None:
        """The organization name when the list supplied one; `null` for the
        CNA without a short name."""

        async def reader(db: AsyncSession) -> dict[str, str | None]:
            rows = await db.execute(
                select(CNA.org_id, CNA.organization_name, CNA.short_name)
            )
            return {
                str(org_id): cna_display_name(organization_name, short_name)
                for org_id, organization_name, short_name in rows.all()
            }

        assert read(loaded.url, reader) == {
            "00000000-0000-4000-8000-0000000000a1": "Example Corporation",
            "00000000-0000-4000-8000-0000000000a2": "Fictional Plugin Foundation",
            "00000000-0000-4000-8000-0000000000a3": None,
        }

    def test_cna_of_every_cve(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> dict[str, str | None]:
            rows = await db.execute(
                select(CVE.cve_id, CNA.org_id).outerjoin(CNA, CNA.id == CVE.cna_id)
            )
            return {
                cve_id: None if org_id is None else str(org_id)
                for cve_id, org_id in rows.all()
            }

        assert read(loaded.url, reader) == {
            cve_id: CNA_OF.get(cve_id) for cve_id in CVE_IDS
        }
        assert set(CNA_OF) == MITRE_INGESTED


class TestCVEs:
    def test_cve_records(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> list[CVE]:
            return list((await db.scalars(select(CVE))).all())

        cves = {cve.cve_id: cve for cve in read(loaded.url, reader)}

        assert sorted(cves) == list(CVE_IDS)
        for cve_id, cve in cves.items():
            n = AGED_PUBLISHED_DAYS.get(cve_id, int(cve_id[-4:]))
            assert cve.description == (
                f"Fictional vulnerability {cve_id} of the Sentinel example dataset."
            ), cve_id
            assert cve.published_date == loaded.ago(n), cve_id
            assert cve.modified_date == (
                loaded.ago(1) if cve_id in NVD_VECTORS else None
            ), cve_id
            assert cve.title == (
                f"Fictional flaw {cve_id}" if cve_id in MITRE_INGESTED else None
            ), cve_id
            if cve_id in REJECTED_CVES:
                assert (cve.cve_state, cve.date_rejected) == ("REJECTED", loaded.ago(2))
            else:
                assert (cve.cve_state, cve.date_rejected) == ("PUBLISHED", None), cve_id

    def test_cvss_assessments_and_cwes(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[set[tuple[str, str, str]], set[tuple[str, str, str]]]:
            cvss = await db.execute(
                select(
                    CVE.cve_id,
                    CVECVSSAssessment.provider_name,
                    CVECVSSAssessment.vector_string,
                ).join(CVE, CVE.id == CVECVSSAssessment.cve_id)
            )
            cwes = await db.execute(
                select(CVE.cve_id, CVECWE.cwe_id, CVECWE.source).join(
                    CVE, CVE.id == CVECWE.cve_id
                )
            )
            return {(c, p, v) for c, p, v in cvss}, {(c, w, s) for c, w, s in cwes}

        cvss, cwes = read(loaded.url, reader)

        assert cvss == {
            *((cve_id, "NVD", vector) for cve_id, vector in NVD_VECTORS.items()),
            *((cve_id, "SUSE", vector) for cve_id, vector in SUSE_VECTORS.items()),
        }
        assert cwes == {(cve_id, cwe, "NVD") for cve_id, cwe in CWES.items()}

    def test_further_ingestions(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> dict[str, list[tuple[Any, ...]]]:
            async def rows(*columns: Any, model: Any) -> list[tuple[Any, ...]]:
                result = await db.execute(
                    select(CVE.cve_id, *columns).join(CVE, CVE.id == model.cve_id)
                )
                return sorted(tuple(row) for row in result)

            return {
                "kev": await rows(
                    CVEKEVEntry.date_added, CVEKEVEntry.reference_url, model=CVEKEVEntry
                ),
                "epss": await rows(
                    CVEEPSSScore.score,
                    CVEEPSSScore.percentile,
                    CVEEPSSScore.assessed_at,
                    model=CVEEPSSScore,
                ),
                "ssvc": await rows(
                    CVESSVCAssessment.exploitation,
                    CVESSVCAssessment.automatable,
                    CVESSVCAssessment.technical_impact,
                    CVESSVCAssessment.version,
                    CVESSVCAssessment.assessed_at,
                    model=CVESSVCAssessment,
                ),
                "external": await rows(
                    CVEExternalIdentifier.source,
                    CVEExternalIdentifier.identifier,
                    model=CVEExternalIdentifier,
                ),
            }

        data = read(loaded.url, reader)
        assessed = loaded.today - timedelta(days=1)

        assert data["kev"] == [
            ("CVE-2099-0001", loaded.today - timedelta(days=2), None)
        ]
        assert data["epss"] == sorted(
            (cve_id, score, percentile, assessed)
            for cve_id, (score, percentile) in EPSS.items()
        )
        assert data["ssvc"] == [
            ("CVE-2099-0010", "poc", "no", "partial", "2.0.3", loaded.ago(3)),
            ("CVE-2099-0013", "active", "yes", "partial", "2.0.3", loaded.ago(4)),
        ]
        assert data["external"] == sorted(
            (cve_id, "GHSA", identifier)
            for cve_id, identifier in GHSA_IDENTIFIERS.items()
        )

    def test_affected_versions(self, loaded: Loaded) -> None:
        """CVEs, Affected Versions: the four scopes of `CVE-2099-0009`, each
        with the fields of its source mapping, and the generated scope of
        `CVE-2099-0013`; no other CVE has an entry."""

        async def reader(
            db: AsyncSession,
        ) -> dict[str, list[dict[str, Any]]]:
            rows = await db.execute(
                select(CVE.cve_id, CVEAffectedVersion).join(
                    CVE, CVE.id == CVEAffectedVersion.cve_id
                )
            )
            by_cve: dict[str, list[dict[str, Any]]] = {}
            for cve_id, entry in rows:
                by_cve.setdefault(cve_id, []).append(
                    {
                        name: getattr(entry, name)
                        for name in ("source_container", *ENTRY_FIELDS)
                    }
                )
            return by_cve

        entries = read(loaded.url, reader)
        by_cve = {
            cve_id: [
                tuple(
                    _files(entry[name]) if name == "program_files" else entry[name]
                    for name in ("source_container", *ENTRY_FIELDS)
                )
                for entry in cve_entries
            ]
            for cve_id, cve_entries in entries.items()
        }

        assert set(by_cve) == {"CVE-2099-0009", "CVE-2099-0013"}
        expected_tar = {
            (scope, *element, *versions)
            for scope, element, *versions in AFFECTED_VERSIONS_0009
        }
        assert sorted(by_cve["CVE-2099-0009"], key=repr) == sorted(
            expected_tar, key=repr
        )
        # Every field of an entry has a value in a scope of CVE-2099-0009,
        # including a field that a later Sentinel version adds.
        assert {
            name
            for name in CVEAffectedVersionEntry.model_fields
            if all(entry[name] is None for entry in entries["CVE-2099-0009"])
        } == set()
        expected_large = {
            (
                "cna",
                "Example",
                "fictional-httpd",
                *((None,) * 8),
                version,
                "semver",
                None,
                None,
                "affected",
            )
            for version in LARGE_SCOPE
        }
        assert sorted(by_cve["CVE-2099-0013"], key=repr) == sorted(
            expected_large, key=repr
        )


def _files(program_files: list[str] | None) -> tuple[str, ...] | None:
    """`program_files` in a hashable form."""
    return None if program_files is None else tuple(program_files)


async def _ticket_rows(
    db: AsyncSession,
) -> dict[int, tuple[str | None, str, str | None, bool, str | None]]:
    assignee = aliased(User)
    rows = await db.execute(
        select(
            Ticket.sequence_id,
            CVE.cve_id,
            Ticket.status,
            assignee.username,
            Ticket.is_confidential,
            resolved_severity_expression(),
        )
        .outerjoin(CVE, CVE.id == Ticket.cve_id)
        .outerjoin(assignee, assignee.id == Ticket.assignee_id)
    )
    return {
        sequence_id: (cve_id, status, username, confidential, severity)
        for sequence_id, cve_id, status, username, confidential, severity in rows
    }


class TestTickets:
    def test_tickets(self, loaded: Loaded) -> None:
        tickets = read(loaded.url, _ticket_rows)

        assert tickets == {
            n: (
                cve_id,
                status.value,
                assignee,
                confidential,
                None if severity is None else severity.value,
            )
            for n, (cve_id, status, assignee, confidential, severity) in TICKETS.items()
        }
        assert (
            sum(not confidential for _, _, _, confidential, _ in tickets.values()) == 29
        )

    def test_the_reader_sees_every_non_confidential_ticket_and_no_other(
        self, loaded: Loaded
    ) -> None:
        """Users: `hgray`, without roles, maintainership, or access grant,
        sees the 29 Tickets that are not confidential and no other."""

        async def reader(db: AsyncSession) -> tuple[set[str], int]:
            page = await ticket_service.list_tickets(
                db, caller=await _caller(db, "hgray"), per_page=100
            )
            return {item.ticket_id for item in page.items}, page.total

        assert read(loaded.url, reader) == (
            {
                f"SNTL-{n}"
                for n, (_, _, _, confidential, _) in TICKETS.items()
                if not confidential
            },
            29,
        )

    def test_the_reader_lists_the_assignees_of_its_tickets(
        self, loaded: Loaded
    ) -> None:
        """Ticket work: List Ticket Assignees lists for `hgray` the assignees
        of the Tickets that are not confidential, the inactive `eblack`,
        who remains the assignee of the Ignored `SNTL-17`, among them."""

        async def reader(db: AsyncSession) -> tuple[list[tuple[str, bool]], int]:
            page = await ticket_service.list_ticket_assignees(
                db, caller=await _caller(db, "hgray"), per_page=100
            )
            return [(user.username, user.active) for user in page.items], page.total

        visible = sorted(
            {
                assignee
                for _, _, assignee, confidential, _ in TICKETS.values()
                if assignee is not None and not confidential
            }
        )
        assert visible == ["asmith", "bwilson", "cwhite", "eblack"]
        assert read(loaded.url, reader) == (
            [(name, name != "eblack") for name in visible],
            4,
        )

    def test_ignore_reasons_and_their_events(self, loaded: Loaded) -> None:
        """example-dataset.md, Tickets and Ticket work: each `Ignored`
        Ticket carries one ignore reason, every other Ticket none, and the
        `status_change` into `Ignored` records the reason with its actor
        (ticket-audit-log.md, `detail` JSONB Schema Contract)."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[dict[int, str | None], dict[int, tuple[str | None, Any, Any]]]:
            rows = await db.execute(select(Ticket.sequence_id, Ticket.ignore_reason))
            reasons = {row.sequence_id: row.ignore_reason for row in rows}
            actor = aliased(User)
            events = await db.execute(
                select(
                    Ticket.sequence_id,
                    actor.username,
                    TicketAuditEvent.comment,
                    TicketAuditEvent.detail,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    TicketAuditEvent.event_type == "status_change",
                    TicketAuditEvent.new_value == TicketStatus.IGNORED.value,
                )
            )
            return reasons, {
                n: (username, comment, detail)
                for n, username, comment, detail in events
            }

        reasons, events = read(loaded.url, reader)

        assert reasons == {
            n: IGNORE_REASONS[n][0].value if n in IGNORE_REASONS else None
            for n in TICKETS
        }
        assert events == {
            n: (
                actor,
                SYSTEM_IGNORE_COMMENTS.get(reason),
                {"ignore_reason": reason.value},
            )
            for n, (reason, actor) in IGNORE_REASONS.items()
        }

    def test_ticket_attributes(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[
            dict[int, tuple[str | None, datetime | None, int | None]],
            dict[int, tuple[str | None, str | None]],
            set[tuple[int, str, str]],
        ]:
            names = await usernames(db)
            tickets = list((await db.scalars(select(Ticket))).all())
            sequence = {ticket.id: ticket.sequence_id for ticket in tickets}
            attributes = {
                ticket.sequence_id: (
                    ticket.severity_manual,
                    ticket.coordinated_release_at,
                    None
                    if ticket.duplicate_of_id is None
                    else sequence[ticket.duplicate_of_id],
                )
                for ticket in tickets
            }
            texts = {
                ticket.sequence_id: (ticket.title, ticket.description)
                for ticket in tickets
            }
            grants = {
                (
                    sequence[grant.ticket_id],
                    names[grant.user_id],
                    names[grant.granted_by_id],
                )
                for grant in (await db.scalars(select(TicketAccessGrant))).all()
            }
            return attributes, texts, grants

        attributes, texts, grants = read(loaded.url, reader)

        expected: dict[int, tuple[str | None, datetime | None, int | None]] = (
            dict.fromkeys(TICKETS, (None, None, None))
        )
        for n, days in COORDINATED_RELEASE_DAYS.items():
            expected[n] = (None, loaded.now + timedelta(days=days), None)
        expected[21] = ("High", None, None)
        expected[22] = (None, None, 21)
        expected[32] = (None, None, 21)  # repointed from SNTL-22
        expected[29] = ("Medium", loaded.now + timedelta(days=21), None)
        expected[30] = ("High", None, None)
        assert attributes == expected
        # Tickets and Ticket work: the Ticket's own title and description.
        assert texts == {n: TICKET_TEXTS.get(n, (None, None)) for n in TICKETS}
        # The access grant of `cwhite` on SNTL-18, the revoked grant of
        # `security-scanner` gone; none on SNTL-19.
        assert grants == {(18, "cwhite", "asmith")}

    def test_priorities_and_their_basis(self, loaded: Loaded) -> None:
        """Priorities: the automatic priority, its basis, the override, and
        the effective priority of every Ticket in the List Tickets
        projection; every Ticket without deciding evidence or an override
        has the `unknown` cell of its severity."""

        async def reader(db: AsyncSession) -> dict[int, tuple[Any, ...]]:
            page = await ticket_service.list_tickets(
                db, caller=await _caller(db, "jdoe"), per_page=100
            )
            return {
                int(item.ticket_id.removeprefix("SNTL-")): (
                    item.priority_basis.severity,
                    item.priority_basis.exploitation,
                    tuple(
                        (evidence.kind, evidence.value)
                        for evidence in item.priority_basis.evidence
                    ),
                    item.priority_automatic,
                    item.priority_override,
                    None
                    if item.priority_override_by is None
                    else item.priority_override_by.username,
                    item.priority,
                )
                for item in page.items
            }

        priorities = read(loaded.url, reader)

        expected: dict[int, tuple[Any, ...]] = {}
        for n, (*_, severity) in TICKETS.items():
            exploitation, evidence, automatic, override = PRIORITIES.get(
                n, ("unknown", (), UNKNOWN_PRIORITIES[severity], None)
            )
            expected[n] = (
                severity,
                exploitation,
                tuple(
                    (kind, loaded.day(int(value)) if kind == "kev" else value)
                    for kind, value in evidence
                ),
                automatic,
                *((None, None) if override is None else override),
                automatic if override is None else override[0],
            )
        assert priorities == expected

    def test_priority_overrides_and_their_events(self, loaded: Loaded) -> None:
        """Priorities: the only override operations are those of SNTL-12,
        above its automatic priority, and SNTL-13, below it and after the
        system event of the rise of its automatic priority. Each override
        names its setter and the time of the operation, the `created_at` of
        its `priority_changed` event, which the aging does not change."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[
            list[tuple[int, str, datetime | None]],
            list[tuple[int, str | None, Any, Any, Any, datetime]],
        ]:
            setter, actor = aliased(User), aliased(User)
            overridden = await db.execute(
                select(Ticket.sequence_id, setter.username, Ticket.priority_override_at)
                .join(setter, setter.id == Ticket.priority_override_by_id)
                .order_by(Ticket.sequence_id)
            )
            events = await db.execute(
                select(
                    Ticket.sequence_id,
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.detail,
                    TicketAuditEvent.created_at,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(TicketAuditEvent.event_type == "priority_changed")
                .order_by(TicketAuditEvent.created_at)
            )
            return (
                [(n, name, at) for n, name, at in overridden],
                [
                    (n, name, old, new, detail, at)
                    for n, name, old, new, detail, at in events
                ],
            )

        overridden, events = read(loaded.url, reader)
        set_events = [
            (n, name, old, new, detail)
            for n, name, old, new, detail, _ in events
            if name is not None
        ]
        set_at = {n: at for n, name, *_, at in events if name is not None}
        [rise_at] = [
            at
            for n, name, old, new, _, at in events
            if (n, name, old, new) == (13, None, "P3", "P1")
        ]

        assert set_events == [
            (12, "bwilson", "P3", "P1", {"override_action": "set"}),
            (13, "asmith", "P1", "P3", {"override_action": "set"}),
        ]
        assert overridden == [(12, "bwilson", set_at[12]), (13, "asmith", set_at[13])]
        assert rise_at < set_at[13]

    def test_ticket_audit_events(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> list[tuple[int, str, str | None, dict[str, Any] | None]]:
            actor = aliased(User)
            rows = await db.execute(
                select(
                    Ticket.sequence_id,
                    TicketAuditEvent.event_type,
                    actor.username,
                    TicketAuditEvent.detail,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
            )
            return [(n, kind, name, detail) for n, kind, name, detail in rows]

        events = read(loaded.url, reader)
        attributed = {(n, kind, name) for n, kind, name, _ in events}

        assert attributed >= ATTRIBUTED_TICKET_EVENTS
        released = [
            (n, detail) for n, kind, _, detail in events if kind == "product_released"
        ]
        # Tickets, `SNTL-14` and `SNTL-26`: one release of each kind of
        # evidence, with its context (ticket-audit-log.md,
        # `product_released`).
        assert sorted(released, key=lambda row: str(row[1])) == sorted(
            [
                (
                    14,
                    {
                        "track": SP7_UPDATE,
                        "package": "fictional-libxml",
                        "product_name": "Fictional Linux Enterprise Server 15 SP7",
                        "product_cpe": SERVER_15_SP7,
                        "evidence": "advisory",
                        "advisory_id": "SUSE-SU-2099:0001-1",
                    },
                ),
                (
                    14,
                    {
                        "track": SP7_UPDATE,
                        "package": "fictional-libxml",
                        "product_name": "Fictional Linux Enterprise Server LTSS 15 SP5",
                        "product_cpe": LTSS_15_SP5,
                        "evidence": "track_release",
                        "release_request_number": 900003,
                    },
                ),
                (
                    14,
                    {
                        "track": SP7_UPDATE,
                        "package": "fictional-libxml",
                        "product_name": "Fictional Linux Enterprise Server 17.0",
                        "product_cpe": SERVER_17,
                        "evidence": "product_ga",
                        "release_request_number": 900003,
                    },
                ),
                (
                    14,
                    {
                        "track": MICRO_6_2_UPDATE,
                        "package": "fictional-libxml",
                        "product_name": "Fictional Linux Enterprise Micro 6.2",
                        "product_cpe": MICRO_6_2,
                        "evidence": "codestream_ga",
                        "ga_project": "SUSE:FLES-Micro-6.2:GA",
                    },
                ),
                (
                    26,
                    {
                        "track": GIT_16,
                        "package": "fictional-libidn",
                        "product_name": "Fictional Linux Enterprise Micro 6.2",
                        "product_cpe": MICRO_6_2,
                        "evidence": "advisory",
                        "advisory_id": "SUSE-FLES-Micro-6.2-1",
                    },
                ),
                (
                    26,
                    {
                        "track": GIT_16,
                        "package": "fictional-libidn",
                        "product_name": "Fictional Linux Enterprise Server 16.0",
                        "product_cpe": SERVER_16,
                        "evidence": "shipped_build",
                        "advisory_id": "SUSE-FLES-Micro-6.2-1",
                    },
                ),
                (
                    26,
                    {
                        "track": GIT_16,
                        "package": "fictional-libunistring",
                        "product_name": "Fictional Linux Enterprise Server 16.0",
                        "product_cpe": SERVER_16,
                        "evidence": "shipped_changelog",
                        "repository": "SUSE:Products:FLES:16.0:x86_64",
                    },
                ),
            ],
            key=lambda row: str(row[1]),
        )

    def test_ticket_text_events(self, loaded: Loaded) -> None:
        """Tickets (the text at creation) and Ticket work: exactly the
        `title_changed` and `description_changed` events of the three
        creations with text, the title change of `SNTL-21`, and the
        description of the `Duplicated` `SNTL-22`, in insertion order, with
        their actors and complete texts (ticket-audit-log.md, Event Type
        Contract)."""

        async def reader(
            db: AsyncSession,
        ) -> list[tuple[Any, ...]]:
            actor = aliased(User)
            rows = await db.execute(
                select(
                    Ticket.sequence_id,
                    TicketAuditEvent.event_type,
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.comment,
                    TicketAuditEvent.detail,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    TicketAuditEvent.event_type.in_(
                        ["title_changed", "description_changed"]
                    )
                )
                .order_by(Ticket.sequence_id, TicketAuditEvent.id)
            )
            return [tuple(row) for row in rows]

        sntl_18_title, sntl_18_description = TICKET_TEXTS[18]
        sntl_21_title, sntl_21_description = TICKET_TEXTS[21]
        sntl_22_description = TICKET_TEXTS[22][1]
        sntl_31_title = TICKET_TEXTS[31][0]
        sntl_21_created_title = "Fictional memory corruption reported upstream"
        assert read(loaded.url, reader) == [
            (18, "title_changed", "asmith", None, sntl_18_title, None, None),
            (
                18,
                "description_changed",
                "asmith",
                None,
                sntl_18_description,
                None,
                None,
            ),
            (21, "title_changed", "asmith", None, sntl_21_created_title, None, None),
            (
                21,
                "description_changed",
                "asmith",
                None,
                sntl_21_description,
                None,
                None,
            ),
            (
                21,
                "title_changed",
                "bwilson",
                sntl_21_created_title,
                sntl_21_title,
                None,
                None,
            ),
            (
                22,
                "description_changed",
                "bwilson",
                None,
                sntl_22_description,
                None,
                None,
            ),
            (31, "title_changed", "bwilson", None, sntl_31_title, None, None),
        ]

    def test_restorations_follow_their_exclusions(self, loaded: Loaded) -> None:
        """Ticket work of `SNTL-16`: `asmith` excludes and restores one
        record at each level, before the SUSE assessment."""
        events = read(
            loaded.url,
            lambda db: _ticket_events(
                db,
                16,
                "package_excluded",
                "package_restored",
                "track_excluded",
                "track_restored",
                "product_excluded",
                "product_restored",
                "cvss_assessment_changed",
            ),
        )

        def track(reference: str, package: str = "fictional-kernel") -> Any:
            return {"track": reference, "package": package}

        def product(reference: str, cpe: str) -> Any:
            return track(reference) | {
                "product_name": PRODUCTS[cpe][2],
                "product_cpe": cpe,
            }

        sp7, sp3 = PRODUCTS[SERVER_15_SP7][2], PRODUCTS[SERVER_15_SP3][2]
        # The NVD assessment of the first ingestion is a system event.
        assert [event for event in events if event[1] == "asmith"] == [
            ("track_excluded", "asmith", SP4_UPDATE, None, track(SP4_UPDATE)),
            (
                "product_excluded",
                "asmith",
                sp7,
                None,
                product(SP5_UPDATE, SERVER_15_SP7),
            ),
            ("package_excluded", "asmith", "fictional-kernel-firmware", None, None),
            ("package_excluded", "asmith", "fictional-kernel-compat", None, None),
            ("package_restored", "asmith", None, "fictional-kernel-compat", None),
            ("track_excluded", "asmith", SP3_UPDATE, None, track(SP3_UPDATE)),
            ("track_restored", "asmith", None, SP3_UPDATE, track(SP3_UPDATE)),
            (
                "product_excluded",
                "asmith",
                sp3,
                None,
                product(SP3_UPDATE, SERVER_15_SP3),
            ),
            (
                "product_restored",
                "asmith",
                None,
                sp3,
                product(SP3_UPDATE, SERVER_15_SP3),
            ),
            (
                "cvss_assessment_changed",
                "asmith",
                None,
                f"SUSE v3.1 {SUSE_VECTORS['CVE-2099-0016']} (5.5)",
                None,
            ),
        ]

    def test_access_grant_revocation(self, loaded: Loaded) -> None:
        """Ticket work of `SNTL-18`: the grant to `cwhite`, then the grant
        to `security-scanner` and its revocation."""
        events = read(
            loaded.url,
            lambda db: _ticket_events(
                db, 18, "access_grant_added", "access_grant_removed"
            ),
        )

        assert events == [
            ("access_grant_added", "asmith", None, "cwhite", None),
            ("access_grant_added", "asmith", None, "security-scanner", None),
            ("access_grant_removed", "asmith", "security-scanner", None, None),
        ]

    def test_reference_edit_and_deletion(self, loaded: Loaded) -> None:
        """References: the edit of the second manual reference of `SNTL-12`
        in one update, and the creation and deletion of the third."""
        draft = "https://advisories.example.com/fictional-openssl/draft"
        edited = "https://advisories.example.com/fictional-openssl/2099-0012"
        deleted = "https://lists.example.com/fictional-openssl/2099-0012"

        async def reader(
            db: AsyncSession,
        ) -> tuple[list[tuple[Any, ...]], str | None]:
            events = await _ticket_events(
                db,
                12,
                *(
                    kind.value
                    for kind in TicketAuditEventType
                    if kind.value.startswith("reference_")
                ),
            )
            description = await db.scalar(
                select(TicketReference.description).where(TicketReference.url == edited)
            )
            return events, description

        events, description = read(loaded.url, reader)

        url = {"url": edited}
        assert events == [
            (
                "reference_added",
                "asmith",
                None,
                "https://bugzilla.example.com/show_bug.cgi?id=1000012",
                None,
            ),
            ("reference_added", "asmith", None, draft, None),
            ("reference_url_changed", "asmith", draft, edited, None),
            ("reference_type_changed", "asmith", "article", "advisory", url),
            (
                "reference_title_changed",
                "asmith",
                "Fictional advisory draft",
                "Fictional advisory",
                url,
            ),
            (
                "reference_description_changed",
                "asmith",
                None,
                "Fixed in fictional-openssl 3.0.99.",
                url,
            ),
            ("reference_added", "asmith", None, deleted, None),
            ("reference_deleted", "asmith", deleted, None, None),
        ]
        assert description == "Fixed in fictional-openssl 3.0.99."

    def test_sntl_32_is_repointed_to_sntl_21(self, loaded: Loaded) -> None:
        """Ticket work of `SNTL-22`: marking `SNTL-22` as a duplicate of
        `SNTL-21` repoints its duplicate `SNTL-32` with a system event
        (ticket-service.md, mark_as_duplicate)."""
        events = read(
            loaded.url,
            lambda db: _ticket_events(
                db, 32, "duplicate_set", "duplicate_target_changed"
            ),
        )

        assert events == [
            ("duplicate_set", "bwilson", None, "SNTL-22", None),
            (
                "duplicate_target_changed",
                None,
                "SNTL-22",
                "SNTL-21",
                {"triggered_by_ticket": "SNTL-22"},
            ),
        ]


async def _ticket_events(
    db: AsyncSession, number: int, *kinds: str
) -> list[tuple[Any, ...]]:
    """The events of `kinds` on `SNTL-{number}`, in the order of their
    creation: (event type, actor, old value, new value, detail)."""
    actor = aliased(User)
    rows = await db.execute(
        select(
            TicketAuditEvent.event_type,
            actor.username,
            TicketAuditEvent.old_value,
            TicketAuditEvent.new_value,
            TicketAuditEvent.detail,
        )
        .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
        .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
        .where(Ticket.sequence_id == number, TicketAuditEvent.event_type.in_(kinds))
        .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
    )
    return [tuple(row) for row in rows]


class TestAgedTickets:
    def test_creation_times_and_events(self, loaded: Loaded) -> None:
        """Aged Tickets: `created_at` is `T - a` days; every other Ticket and
        every Ticket event keeps the time of the load."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[dict[int, datetime], datetime, datetime, list[int], list[str]]:
            created = dict(
                (await db.execute(select(Ticket.sequence_id, Ticket.created_at))).all()
            )
            first_user = await db.scalar(select(func.min(User.created_at)))
            first_event = await db.scalar(select(func.min(TicketAuditEvent.created_at)))
            assert first_user is not None
            assert first_event is not None
            # The aging is the last write of an aged Ticket and sets its
            # `updated_at`; an event of the aging would share that time.
            # SNTL-27, whose coordinated release date follows its aging, is
            # checked below.
            at_or_after_aging = await db.scalars(
                select(Ticket.sequence_id)
                .join(TicketAuditEvent, TicketAuditEvent.ticket_id == Ticket.id)
                .where(
                    Ticket.sequence_id.in_([n for n in AGED if n != 27]),
                    TicketAuditEvent.created_at >= Ticket.updated_at,
                )
            )
            # SNTL-27 is aged after SNTL-26, whose aging is its last write.
            sntl_26_aged = await db.scalar(
                select(Ticket.updated_at).where(Ticket.sequence_id == 26)
            )
            assert sntl_26_aged is not None
            sntl_27_after_aging = await db.scalars(
                select(TicketAuditEvent.event_type)
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .where(
                    Ticket.sequence_id == 27,
                    TicketAuditEvent.created_at >= sntl_26_aged,
                )
            )
            return (
                created,
                first_user,
                first_event,
                list(at_or_after_aging),
                list(sntl_27_after_aging),
            )

        created, first_user, first_event, at_or_after_aging, sntl_27_after_aging = read(
            loaded.url, reader
        )

        assert {n: created[n] for n in AGED} == {
            n: loaded.ago(days) for n, days in AGED.items()
        }
        # Aging creates no Ticket event (ticket-audit-log.md, No-Event Matrix);
        # after its aging, SNTL-27 receives only its coordinated release date.
        assert at_or_after_aging == []
        assert sntl_27_after_aging == ["coordinated_release_changed"]
        # Database times of the load: later than the first operation.
        assert all(created[n] >= first_user for n in TICKETS if n not in AGED)
        assert first_event >= first_user

    def test_each_overdue_value_lists_the_aged_tickets_in_that_phase(
        self, loaded: Loaded
    ) -> None:
        """ticket-deadlines.md, Relation to the Overdue Filter: right after
        the load, `overdue=X` lists exactly the aged Tickets whose current
        phase is `X`, past due."""

        async def reader(
            db: AsyncSession,
        ) -> dict[str, list[tuple[int, Any, Any]]]:
            caller = await _caller(db, "jdoe")
            listed: dict[str, list[tuple[int, Any, Any]]] = {}
            for phase in OVERDUE:
                page = await ticket_service.list_tickets(
                    db, caller=caller, overdue=[MilestonePhase(phase)], per_page=100
                )
                listed[phase] = sorted(
                    (
                        int(item.ticket_id.removeprefix("SNTL-")),
                        item.current_phase.phase,
                        item.current_phase.milestone,
                    )
                    for item in page.items
                )
            return listed

        listed = read(loaded.url, reader)

        assert listed == {
            phase: [
                (n, CurrentPhase(phase), MilestoneStatus.OVERDUE)
                for n in sorted(numbers)
            ]
            for phase, numbers in OVERDUE.items()
        }

    def test_sntl_9_is_in_analysis_without_an_assignee(self, loaded: Loaded) -> None:
        """Tickets (SNTL-9): taken by `eblack`, then unassigned by its
        deactivation, with the status kept."""

        async def reader(
            db: AsyncSession,
        ) -> list[tuple[Any, ...]]:
            actor = aliased(User)
            rows = await db.execute(
                select(
                    TicketAuditEvent.event_type,
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.comment,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    Ticket.sequence_id == 9,
                    TicketAuditEvent.event_type.in_(["assignment", "status_change"]),
                )
                .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
            )
            return [tuple(row) for row in rows]

        assert read(loaded.url, reader) == [
            ("assignment", "eblack", None, "eblack", None),
            ("status_change", None, "New", "Analysis", None),
            (
                "assignment",
                None,
                "eblack",
                None,
                "Unassigned from eblack: user deactivated",
            ),
        ]

    def test_sntl_17_keeps_its_inactive_assignee(self, loaded: Loaded) -> None:
        """Tickets (SNTL-17): ignored by `eblack`, whom the auto-assignment
        of the ignore makes its assignee; the deactivation of `eblack` that
        follows clears no assignment of an Ignored Ticket, so the inactive
        `eblack` remains its assignee."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[list[tuple[Any, ...]], tuple[Any, ...]]:
            actor = aliased(User)
            rows = await db.execute(
                select(
                    TicketAuditEvent.event_type,
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    Ticket.sequence_id == 17,
                    TicketAuditEvent.event_type.in_(["assignment", "status_change"]),
                )
                .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
            )
            assignee = (
                await db.execute(
                    select(User.username, User.active)
                    .join(Ticket, Ticket.assignee_id == User.id)
                    .where(Ticket.sequence_id == 17)
                )
            ).one()
            return [tuple(row) for row in rows], tuple(assignee)

        events, assignee = read(loaded.url, reader)
        assert events == [
            ("assignment", "eblack", None, "eblack"),
            ("status_change", None, "New", "Analysis"),
            ("status_change", "eblack", "Analysis", "Ignored"),
        ]
        assert assignee == ("eblack", False)

    def test_sntl_14_resolves_with_the_last_release_record(
        self, loaded: Loaded
    ) -> None:
        """Tickets (SNTL-14): its `SUSE:FLES-Micro-6.2:Update` track keeps
        the Ticket in `Analysis` until track release detection sets it to
        `FIXED`; the Ticket then becomes `Analyzed` and becomes `Resolved`
        with the last of its four release records, the `codestream_ga`
        evidence of `Micro 6.2`; it and the `product_ga` evidence of `Server
        17.0` have no `released_at` (tickets.md, Gate: Analyzed →
        Resolved)."""

        async def reader(db: AsyncSession) -> list[tuple[Any, ...]]:
            rows = await db.execute(
                select(
                    TicketAuditEvent.event_type,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.detail["evidence"].astext,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .where(
                    Ticket.sequence_id == 14,
                    TicketAuditEvent.user_id.is_(None),
                    TicketAuditEvent.event_type.in_(
                        ["track_status_changed", "product_released", "status_change"]
                    ),
                )
                .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
            )
            return [tuple(row) for row in rows]

        events = read(loaded.url, reader)
        first_detection = events.index(
            ("track_status_changed", "AFFECTED", "FIXED", None)
        )
        released_at = (loaded.ago(2), loaded.ago(3))
        assert events[first_detection:] == [
            ("track_status_changed", "AFFECTED", "FIXED", None),
            ("track_status_changed", "ANALYSIS", "FIXED", None),
            ("status_change", "Analysis", "Analyzed", None),
            (
                "product_released",
                None,
                released_at[0].isoformat().replace("+00:00", "Z"),
                "advisory",
            ),
            (
                "product_released",
                None,
                released_at[1].isoformat().replace("+00:00", "Z"),
                "track_release",
            ),
            ("product_released", None, None, "product_ga"),
            ("product_released", None, None, "codestream_ga"),
            ("status_change", "Analyzed", "Resolved", None),
        ]

    def test_sntl_14_track_release_time_is_the_request_acceptance(
        self, loaded: Loaded
    ) -> None:
        """Tickets (SNTL-14): the `track_release` time of `Server LTSS 15
        SP5` is the acceptance time of the release request `900003` (IBS
        Requests: `accepted` at `T - 3d`)."""

        async def reader(db: AsyncSession) -> tuple[Any, Any]:
            accepted = (
                await db.execute(
                    select(IBSRequest.state, IBSRequest.upstream_updated_at).where(
                        IBSRequest.request_number == 900003
                    )
                )
            ).one()
            released = (
                await db.execute(
                    select(TicketPackageProduct.released_at)
                    .join(Product, Product.id == TicketPackageProduct.product_id)
                    .where(
                        Product.cpe == LTSS_15_SP5,
                        TicketPackageProduct.release_evidence == TRACK_RELEASE,
                    )
                )
            ).scalar_one()
            return tuple(accepted), released

        (state, accepted_at), released_at = read(loaded.url, reader)
        assert state == "accepted"
        assert released_at == accepted_at == loaded.ago(3)

    def test_sntl_26_git_product_releases_in_order(self, loaded: Loaded) -> None:
        """Tickets (SNTL-26): Product release detection records, on the
        `fictional-libidn` track, the advisory `SUSE-FLES-Micro-6.2-1` of
        `Micro 6.2` at `T - 22d` and then the shipped build of the same
        advisory for `Server 16.0`, without a time, and then, on the
        `fictional-libunistring` track, the shipped changelog of
        `Server 16.0`, without a time (git-product-release-detection.md,
        Release Evidence)."""

        async def reader(db: AsyncSession) -> list[tuple[Any, ...]]:
            rows = await db.execute(
                select(
                    TicketAuditEvent.user_id,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.detail["package"].astext,
                    TicketAuditEvent.detail["product_cpe"].astext,
                    TicketAuditEvent.detail["evidence"].astext,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .where(
                    Ticket.sequence_id == 26,
                    TicketAuditEvent.event_type == "product_released",
                )
                .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
            )
            return [tuple(row) for row in rows]

        issued = loaded.ago(22).isoformat().replace("+00:00", "Z")
        assert read(loaded.url, reader) == [
            (None, issued, "fictional-libidn", MICRO_6_2, "advisory"),
            (None, None, "fictional-libidn", SERVER_16, "shipped_build"),
            (None, None, "fictional-libunistring", SERVER_16, "shipped_changelog"),
        ]

    def test_every_release_evidence_value_occurs(self, loaded: Loaded) -> None:
        """Tickets (SNTL-14): with the shipped build and shipped changelog
        evidence of `SNTL-26`, a client can show each `release_evidence`
        value, and a `released_at` of `null` beside the `product_ga`,
        `codestream_ga`, `shipped_build`, and `shipped_changelog` evidence."""

        async def reader(db: AsyncSession) -> set[tuple[str, bool]]:
            rows = await db.execute(
                select(
                    TicketPackageProduct.release_evidence,
                    TicketPackageProduct.released_at.is_(None),
                )
                .where(TicketPackageProduct.release_evidence.is_not(None))
                .distinct()
            )
            return {(str(value), bool(timeless)) for value, timeless in rows}

        timeless = {
            ProductReleaseEvidence.PRODUCT_GA,
            ProductReleaseEvidence.CODESTREAM_GA,
            ProductReleaseEvidence.SHIPPED_BUILD,
            ProductReleaseEvidence.SHIPPED_CHANGELOG,
        }
        assert read(loaded.url, reader) == {
            (member.value, member in timeless) for member in ProductReleaseEvidence
        }


class TestEmbargoes:
    def test_due_dates_divide_the_coordinated_release_window(
        self, loaded: Loaded
    ) -> None:
        """Embargoes: the due dates of `SNTL-18`, `SNTL-27`, and `SNTL-29`,
        which keeps its coordinated release date after its embargo, divide
        the window from `created_at` to the coordinated release date
        (ticket-deadlines.md, Coordinated Release Window), not the SLA
        window, and their current phases."""

        async def reader(
            db: AsyncSession,
        ) -> dict[int, tuple[datetime, DueDates | None, TicketCurrentPhase]]:
            caller = await _caller(db, "jdoe")
            details = {}
            for n in COORDINATED_RELEASE_DAYS:
                detail = await ticket_service.get_ticket_detail(
                    db, ticket_id=f"SNTL-{n}", caller=caller
                )
                details[n] = (detail.created_at, detail.due_dates, detail.current_phase)
            return details

        details = read(loaded.url, reader)

        def window_dates(created: datetime, release: datetime) -> DueDates:
            window = (release - created) // timedelta(microseconds=1)
            return DueDates(
                **{
                    phase: created + timedelta(microseconds=window * share // 100)
                    for phase, share in SHARES.items()
                }
            )

        created_18, due_18, phase_18 = details[18]
        assert due_18 == window_dates(created_18, loaded.now + timedelta(days=14))
        # A tenth of about 14 days: shorter than the 3 days of its SLA.
        assert due_18 is not None
        assert due_18.triage - created_18 < timedelta(days=3)
        assert phase_18 == TicketCurrentPhase(
            CurrentPhase.TRIAGE, MilestoneStatus.PENDING
        )
        _, due_27, phase_27 = details[27]
        assert due_27 == DueDates(
            triage=loaded.ago(11),
            submission=loaded.ago(6),
            um=loaded.ago(5),
            qa=loaded.ago(2),
            release=loaded.ago(2),
        )
        assert phase_27 == TicketCurrentPhase(CurrentPhase.QA, MilestoneStatus.OVERDUE)
        # Not confidential after its embargo, it keeps its coordinated
        # release date, which still decides its due dates.
        created_29, due_29, phase_29 = details[29]
        assert due_29 == window_dates(created_29, loaded.now + timedelta(days=21))
        assert due_29 is not None
        assert due_29.triage - created_29 < timedelta(days=9)  # medium SLA
        assert phase_29 == TicketCurrentPhase(
            CurrentPhase.TRIAGE, MilestoneStatus.PENDING
        )

    @pytest.mark.parametrize(
        ("caller", "confidential"),
        [
            pytest.param("jdoe", {"SNTL-18", "SNTL-19", "SNTL-27"}, id="all-scope"),
            # Through the access grant and the maintainership of SNTL-18.
            pytest.param("cwhite", {"SNTL-18"}, id="grant"),
            pytest.param("dbrown", {"SNTL-18"}, id="maintainer"),
        ],
    )
    def test_embargo_filters(
        self, loaded: Loaded, caller: str, confidential: set[str]
    ) -> None:
        """Embargoes: right after the load, `is_confidential=true` and
        `coordinated_release_passed=true` (tickets.md, List Tickets, Embargo
        filters) list the visible confidential Tickets and, of them, the
        expired embargo `SNTL-27`, which only the `all` scope sees."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[tuple[set[str], int], tuple[set[str], int]]:
            ticket_caller = await _caller(db, caller)
            listed = await ticket_service.list_tickets(
                db, caller=ticket_caller, is_confidential=True, per_page=100
            )
            passed = await ticket_service.list_tickets(
                db, caller=ticket_caller, coordinated_release_passed=True, per_page=100
            )
            return (
                ({item.ticket_id for item in listed.items}, listed.total),
                ({item.ticket_id for item in passed.items}, passed.total),
            )

        (listed, total), (passed, passed_total) = read(loaded.url, reader)

        assert (listed, total) == (confidential, len(confidential))
        expired = {"SNTL-27"} & confidential
        assert (passed, passed_total) == (expired, len(expired))


class TestPackages:
    def test_tracks_products_and_eligibility(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[
            set[tuple[int, str, bool]],
            dict[TrackKey, tuple[str, str, str, bool]],
            set[tuple[TrackKey, str, bool, bool, str, datetime | None, bool]],
        ]:
            packages = await db.execute(
                select(
                    Ticket.sequence_id,
                    TicketPackage.package_name,
                    TicketPackage.deleted_at,
                ).join(Ticket, Ticket.id == TicketPackage.ticket_id)
            )
            track_key = (
                Ticket.sequence_id,
                TicketPackage.package_name,
                TicketPackageTrack.reference,
            )
            tracks = await db.execute(
                select(
                    *track_key,
                    TicketPackageTrack.workflow_type,
                    TicketPackageTrack.status,
                    TicketPackageTrack.delivery_status,
                    TicketPackageTrack.deleted_at,
                )
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            )
            products = await db.execute(
                select(
                    *track_key,
                    Product.cpe,
                    TicketPackageProduct.eligible,
                    TicketPackageProduct.is_eligible_override,
                    TicketPackageProduct.release_evidence,
                    TicketPackageProduct.released_at,
                    TicketPackageProduct.deleted_at,
                )
                .join(Product, Product.id == TicketPackageProduct.product_id)
                .join(
                    TicketPackageTrack,
                    TicketPackageTrack.id
                    == TicketPackageProduct.ticket_package_track_id,
                )
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            )
            return (
                {(n, package, deleted is not None) for n, package, deleted in packages},
                {(n, p, r): (w, s, d, x is not None) for n, p, r, w, s, d, x in tracks},
                {
                    ((n, p, r), c, e, o, ev or "", ra, x is not None)
                    for n, p, r, c, e, o, ev, ra, x in products
                },
            )

        packages, tracks, products = read(loaded.url, reader)

        assert packages == {
            (n, package, (n, package) in EXCLUDED_PACKAGES) for n, package, _ in TRACKS
        }
        assert tracks == {
            key: (workflow.value, status.value, delivery.value, key in EXCLUDED_TRACKS)
            for key, (workflow, status, delivery, _) in TRACKS.items()
        }
        assert products == {
            (
                key,
                cpe,
                eligible,
                (key, cpe) in OVERRIDDEN_PRODUCTS,
                evidence,
                None if days is None else loaded.ago(days),
                (key, cpe) in EXCLUDED_PRODUCTS,
            )
            for key, (_, _, _, occurrences) in TRACKS.items()
            for cpe, (eligible, evidence) in occurrences.items()
            for days in (RELEASED_DAYS_AGO.get((key, cpe)),)
        }

    def test_sntl_16_package_tree_actionability(self, loaded: Loaded) -> None:
        """Packages, Tracks, and Maintainers: the package tree of `SNTL-16`
        holds a direct exclusion at each level and every
        `non_actionable_reason` (package-model.md, Derived Actionability)."""

        async def reader(db: AsyncSession) -> dict[str, Any]:
            packages = await package_service.get_ticket_packages(
                db,
                ticket_id="SNTL-16",
                caller=await _caller(db, "asmith"),
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            )
            return {
                package.package_name: (
                    package.actionable,
                    package.non_actionable_reason,
                    {
                        track.reference: (
                            track.actionable,
                            track.non_actionable_reason,
                            {
                                product.product_cpe: (
                                    product.actionable,
                                    product.non_actionable_reason,
                                )
                                for product in track.products
                            },
                        )
                        for track in package.tracks
                    },
                )
                for package in packages
            }

        def level(reason: str | None) -> tuple[bool, NonActionableReason | None]:
            return reason is None, None if reason is None else NonActionableReason(
                reason
            )

        assert read(loaded.url, reader) == {
            package: (
                *level(reason),
                {
                    reference: (
                        *level(track_reason),
                        {cpe: level(r) for cpe, r in products.items()},
                    )
                    for reference, (track_reason, products) in tracks.items()
                },
            )
            for package, (reason, tracks) in SNTL_16_TREE.items()
        }

    def test_eligibility_override_and_its_provenance(self, loaded: Loaded) -> None:
        """Packages, Tracks, and Maintainers: `asmith` sets the override of
        `Server LTSS 15 SP5` after the SUSE assessment; its provenance names
        `asmith` and the `created_at` of its `product_eligibility_changed`
        event (package-model.md, Override Model), which follows the
        automatic `cvss` event of the assessment."""

        async def reader(
            db: AsyncSession,
        ) -> tuple[
            list[tuple[str, bool, str | None, datetime | None]],
            list[tuple[Any, ...]],
        ]:
            packages = await package_service.get_ticket_packages(
                db,
                ticket_id="SNTL-16",
                caller=await _caller(db, "jdoe"),
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            )
            overrides = [
                (
                    product.product_cpe,
                    product.eligible,
                    None
                    if product.eligibility_override_by is None
                    else product.eligibility_override_by.username,
                    product.eligibility_override_at,
                )
                for package in packages
                for track in package.tracks
                for product in track.products
                if product.is_eligible_override
            ]
            actor = aliased(User)
            events = await db.execute(
                select(
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.detail,
                    TicketAuditEvent.created_at,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    Ticket.sequence_id == 16,
                    TicketAuditEvent.event_type == "product_eligibility_changed",
                )
                .order_by(TicketAuditEvent.created_at)
            )
            return overrides, [tuple(row) for row in events]

        overrides, events = read(loaded.url, reader)

        detail = {
            "track": SP5_UPDATE,
            "package": "fictional-kernel",
            "product_name": "Fictional Linux Enterprise Server LTSS 15 SP5",
            "product_cpe": LTSS_15_SP5,
        }
        [(_, *automatic), (_, *manual)] = events
        assert [(name, *rest[:3]) for name, *rest in events] == [
            (None, "true", "false", {**detail, "reason": "cvss"}),
            (
                "asmith",
                "false",
                "false",
                {**detail, "reason": "va_override", "override_action": "set"},
            ),
        ]
        assert overrides == [(LTSS_15_SP5, False, "asmith", manual[3])]
        assert automatic[3] < manual[3]

    def test_a_suse_score_at_the_threshold_reopens_only_the_ticket_without_override(
        self, loaded: Loaded
    ) -> None:
        """Packages, Tracks, and Maintainers: a SUSE assessment of `7.0`, the
        threshold of the Product, makes `Server LTSS 15 SP5` of `SNTL-15`
        eligible and moves the Ticket from `Resolved` back to `Analyzed`
        (tickets.md, Gate: Analyzed → Resolved, clause (c)); on `SNTL-16` the
        override keeps the Product not eligible and the Ticket `Resolved`.
        The session discards the assessments."""

        async def reader(
            db: AsyncSession,
        ) -> dict[int, tuple[str, bool, bool, bool]]:
            raised: dict[int, tuple[str, bool, bool, bool]] = {}
            asmith = await db.scalar(select(User.id).where(User.username == "asmith"))
            assert asmith is not None
            for n, cve_id, package in (
                (15, "CVE-2099-0015", "fictional-sudo"),
                (16, "CVE-2099-0016", "fictional-kernel"),
            ):
                ticket = await db.scalar(select(Ticket).where(Ticket.sequence_id == n))
                cve = await db.scalar(select(CVE.id).where(CVE.cve_id == cve_id))
                assert ticket is not None
                assert cve is not None
                await ticket_mutations.upsert_cvss_assessment(
                    db,
                    cve_id=cve,
                    provider="SUSE",
                    vector_string="CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",  # 7.0
                    caller=ticket_mutations.CVSSMutationCaller.MANUAL_SUSE,
                    acting_user_id=asmith,
                    ticket_caller=await _caller(db, "asmith"),
                )
                eligible, override = (
                    await db.execute(
                        select(
                            TicketPackageProduct.eligible,
                            TicketPackageProduct.is_eligible_override,
                        )
                        .join(TicketPackageTrack)
                        .join(TicketPackage)
                        .join(Product)
                        .where(
                            TicketPackage.ticket_id == ticket.id,
                            TicketPackage.package_name == package,
                            TicketPackageTrack.reference == SP5_UPDATE,
                            Product.cpe == LTSS_15_SP5,
                        )
                    )
                ).one()
                status = await db.scalar(
                    select(Ticket.status).where(Ticket.id == ticket.id)
                )
                assert status is not None
                reopened = any(
                    effect.ticket_id == ticket.id
                    for effect in pending_ticket_convergence_effects(db)
                )
                raised[n] = (status, eligible, override, reopened)
            return raised

        assert read(loaded.url, reader) == {
            15: (ANALYZED, True, False, True),
            16: (RESOLVED, False, True, False),
        }
        assert read(loaded.url, ticket_statuses) == {
            n: status.value for n, (_, status, _, _, _) in TICKETS.items()
        }

    def test_sntl_15_product_below_the_threshold_without_override(
        self, loaded: Loaded
    ) -> None:
        """Packages, Tracks, and Maintainers: the SUSE assessment of
        `CVE-2099-0015` makes `Server LTSS 15 SP5` of `SNTL-15`, eligible
        through the fallback score until then, not eligible with one
        automatic `cvss` event, and no override follows."""

        async def reader(db: AsyncSession) -> list[tuple[Any, ...]]:
            actor = aliased(User)
            rows = await db.execute(
                select(
                    actor.username,
                    TicketAuditEvent.old_value,
                    TicketAuditEvent.new_value,
                    TicketAuditEvent.detail,
                )
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .outerjoin(actor, actor.id == TicketAuditEvent.user_id)
                .where(
                    Ticket.sequence_id == 15,
                    TicketAuditEvent.event_type == "product_eligibility_changed",
                )
            )
            return [tuple(row) for row in rows]

        assert read(loaded.url, reader) == [
            (
                None,
                "true",
                "false",
                {
                    "track": SP5_UPDATE,
                    "package": "fictional-sudo",
                    "product_name": "Fictional Linux Enterprise Server LTSS 15 SP5",
                    "product_cpe": LTSS_15_SP5,
                    "reason": "cvss",
                },
            )
        ]

    def test_track_states_of_the_ticket_screen(self, loaded: Loaded) -> None:
        """Packages, Tracks, and Maintainers: the track of the `Duplicated`
        `SNTL-22` has every milestone `null`; `SNTL-30`, `Analyzed` without a
        CVE, has due dates and a `null` current phase. Aged Tickets: the Git
        track of `SNTL-12` has its submission done through its pull request
        and its `um` pending until `T + 1d`, and the `FIXED` Git tracks of
        `SNTL-26` have every milestone done: `fictional-libidn` its
        submission and `um` through its pull requests and its `qa` through
        the release of its two Products, and `fictional-libunistring`, which
        has no pull request, its `qa` through the release of its Product and
        its earlier milestones through Monotonicity (ticket-deadlines.md,
        Track Milestones; Ticket Current Phase)."""

        async def reader(db: AsyncSession) -> dict[str, Any]:
            caller = await _caller(db, "jdoe")

            async def milestones(ticket_id: str, name: str) -> tuple[Any, ...]:
                packages = await package_service.get_ticket_packages(
                    db,
                    ticket_id=ticket_id,
                    caller=caller,
                    evaluation_date=loaded.today,
                    evaluation_instant=loaded.now,
                )
                [track] = next(p for p in packages if p.package_name == name).tracks
                m = track.milestones
                return (m.triage, m.submission, m.um, m.qa, m.current_phase)

            detail = await ticket_service.get_ticket_detail(
                db, ticket_id="SNTL-30", caller=caller
            )
            return {
                "SNTL-12": await milestones("SNTL-12", "fictional-zlib"),
                "SNTL-22": await milestones("SNTL-22", "fictional-lz4"),
                "SNTL-26": await milestones("SNTL-26", "fictional-libidn"),
                "SNTL-26 libunistring": await milestones(
                    "SNTL-26", "fictional-libunistring"
                ),
                "SNTL-30": await milestones("SNTL-30", "fictional-libarchive"),
                "SNTL-30 detail": (
                    detail.due_dates is not None,
                    detail.current_phase,
                ),
            }

        done, pending = MilestoneStatus.DONE, MilestoneStatus.PENDING
        assert read(loaded.url, reader) == {
            "SNTL-12": (done, done, pending, pending, CurrentPhase.UM),
            "SNTL-22": (None, None, None, None, None),
            "SNTL-26": (done, done, done, done, CurrentPhase.DONE),
            "SNTL-26 libunistring": (done, done, done, done, CurrentPhase.DONE),
            "SNTL-30": (done, None, None, None, None),
            "SNTL-30 detail": (True, TicketCurrentPhase(None, None)),
        }

    def test_sntl_26_never_moves_back_from_analyzed(self, loaded: Loaded) -> None:
        """Tickets: the `FIXED` Git tracks of `SNTL-26` are set before its
        SUSE assessment, so the Ticket reaches `Analyzed` once and stays
        there."""

        async def reader(db: AsyncSession) -> list[tuple[str | None, ...]]:
            rows = await db.execute(
                select(TicketAuditEvent.old_value, TicketAuditEvent.new_value)
                .join(Ticket, Ticket.id == TicketAuditEvent.ticket_id)
                .where(
                    Ticket.sequence_id == 26,
                    TicketAuditEvent.event_type == "status_change",
                )
                .order_by(TicketAuditEvent.created_at, TicketAuditEvent.id)
            )
            return [tuple(row) for row in rows]

        assert read(loaded.url, reader) == [
            ("New", "Analysis"),
            ("Analysis", "Analyzed"),
        ]

    def test_package_names_leave_out_the_excluded_package(self, loaded: Loaded) -> None:
        """Packages, Tracks, and Maintainers: `package_names` of `SNTL-16`
        lists its packages that are not excluded (tickets.md,
        TicketSummary)."""

        async def reader(db: AsyncSession) -> tuple[str, ...]:
            page = await ticket_service.list_tickets(
                db, caller=await _caller(db, "jdoe"), per_page=100
            )
            [item] = [item for item in page.items if item.ticket_id == "SNTL-16"]
            return item.package_names

        assert read(loaded.url, reader) == (
            "fictional-kernel",
            "fictional-kernel-compat",
        )

    def test_maintainers(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> set[tuple[int, str, str]]:
            rows = await db.execute(
                select(Ticket.sequence_id, TicketPackage.package_name, User.username)
                .select_from(TicketPackageMaintainer)
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageMaintainer.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
                .join(User, User.id == TicketPackageMaintainer.user_id)
            )
            return {(n, package, name) for n, package, name in rows}

        assert read(loaded.url, reader) == MAINTAINERS

    def test_package_tree_names_the_maintainers(self, loaded: Loaded) -> None:
        """The package tree of `SNTL-12` names both maintainers of its shared
        package and the one of its other package (tickets.md,
        PackageDetail)."""

        async def reader(db: AsyncSession) -> dict[str, list[str]]:
            packages = await package_service.get_ticket_packages(
                db,
                ticket_id="SNTL-12",
                caller=await _caller(db, "asmith"),
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            )
            return {
                p.package_name: [m.username for m in p.maintainers] for p in packages
            }

        assert read(loaded.url, reader) == {
            "fictional-openssl": ["dbrown", "ghill"],
            "fictional-zlib": ["ghill"],
        }

    def test_sntl_11_lists_more_than_ten_package_names(self, loaded: Loaded) -> None:
        """`SNTL-11` holds 12 packages, more than ten besides its first, with
        `fictional-curl` first (tickets.md, TicketSummary)."""

        async def reader(db: AsyncSession) -> tuple[str, ...]:
            page = await ticket_service.list_tickets(
                db, caller=await _caller(db, "jdoe"), per_page=100
            )
            [item] = [item for item in page.items if item.ticket_id == "SNTL-11"]
            return item.package_names

        assert read(loaded.url, reader) == ("fictional-curl", *SNTL_11_MORE_PACKAGES)

    @pytest.mark.parametrize(
        ("maintainer", "expected"),
        [
            pytest.param(
                "dbrown",
                (
                    {
                        ("SNTL-11", "fictional-curl", GIT_16),
                        ("SNTL-12", "fictional-openssl", SP7_UPDATE),
                    },
                    {
                        ("SNTL-13", "fictional-httpd", SP7_UPDATE),
                        ("SNTL-18", "fictional-openssh", SP7_UPDATE),
                    },
                    {("SNTL-14", "fictional-libxml", SP7_UPDATE)},
                ),
                id="dbrown",
            ),
            pytest.param(
                "ghill",
                (
                    {("SNTL-12", "fictional-openssl", SP7_UPDATE)},
                    {
                        ("SNTL-12", "fictional-zlib", GIT_16),
                        ("SNTL-26", "fictional-glibc", SP7_UPDATE),
                    },
                    set(),
                ),
                id="ghill",
            ),
            # The reader maintains no package (Users).
            pytest.param("hgray", (set(), set(), set()), id="hgray"),
        ],
    )
    def test_maintainer_workbenches(
        self,
        loaded: Loaded,
        maintainer: str,
        expected: tuple[set[tuple[str, str, str]], ...],
    ) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[list[MaintainerWorkItem], ...]:
            caller = await _caller(db, maintainer)
            day, instant = loaded.today, loaded.now
            pages = [
                await operation(
                    db,
                    caller=caller,
                    owner_user_id=caller.user_id,
                    evaluation_date=day,
                    evaluation_instant=instant,
                )
                for operation in (
                    package_service.list_maintainer_pending_work,
                    package_service.list_maintainer_in_progress_work,
                    package_service.list_maintainer_completed_work,
                )
            ]
            for page in pages:
                assert page.total == len(page.items)
            return tuple(list(page.items) for page in pages)

        lists = read(loaded.url, reader)

        assert (
            tuple(
                {(i.ticket_id, i.package_name, i.reference) for i in items}
                for items in lists
            )
            == expected
        )

    @pytest.mark.parametrize(
        ("reader", "expected"),
        [
            # Effective scope `all` and the access grant of SNTL-18.
            pytest.param("asmith", ["SNTL-13", "SNTL-18"], id="asmith"),
            pytest.param("cwhite", ["SNTL-13", "SNTL-18"], id="cwhite"),
            # No visibility branch of SNTL-18 of their own.
            pytest.param("ghill", ["SNTL-13"], id="ghill"),
            pytest.param("hgray", ["SNTL-13"], id="hgray"),
        ],
    )
    def test_another_user_reads_the_in_progress_of_dbrown(
        self, loaded: Loaded, reader: str, expected: list[str]
    ) -> None:
        """maintainer.md (Another User's Workbench); example-dataset.md
        (Packages, Tracks, and Maintainers)."""

        async def read_work(db: AsyncSession) -> list[str]:
            owner = await _caller(db, "dbrown")
            page = await package_service.list_maintainer_in_progress_work(
                db,
                caller=await _caller(db, reader),
                owner_user_id=owner.user_id,
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            )
            assert page.total == len(page.items)
            return sorted(item.ticket_id for item in page.items)

        assert read(loaded.url, read_work) == expected

    def test_dbrown_sees_the_confidential_sntl_18_through_maintainership(
        self, loaded: Loaded
    ) -> None:
        async def reader(db: AsyncSession) -> list[MaintainerWorkItem]:
            work = await package_service.get_maintainer_ticket_work(
                db,
                ticket_id="SNTL-18",
                caller=await _caller(db, "dbrown"),
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            )
            return list(work.in_progress)

        # `dbrown` holds no role, so only maintainership makes SNTL-18
        # visible; its row says that the Ticket is confidential.
        assert [
            (i.ticket_id, i.package_name, i.reference, i.is_confidential)
            for i in read(loaded.url, reader)
        ] == [("SNTL-18", "fictional-openssh", SP7_UPDATE, True)]


class TestIBSRequests:
    def test_requests(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> dict[int, tuple[str, int | None, datetime, datetime]]:
            requests = await db.scalars(select(IBSRequest))
            return {
                request.request_number: (
                    request.state,
                    request.superseded_by_request_number,
                    request.upstream_created_at,
                    request.upstream_updated_at,
                )
                for request in requests
            }

        assert read(loaded.url, reader) == {
            number: (state, None, loaded.ago(created), loaded.ago(updated))
            for number, (_, _, created, state, updated) in IBS_REQUESTS.items()
        }

    def test_actions_and_correlations(self, loaded: Loaded) -> None:
        async def reader(
            db: AsyncSession,
        ) -> tuple[list[tuple[Any, ...]], set[tuple[int, TrackKey]]]:
            actions = await db.execute(
                select(
                    IBSRequest.request_number,
                    IBSRequestAction.action_type,
                    IBSRequestAction.source_project,
                    IBSRequestAction.source_package,
                    IBSRequestAction.target_project,
                    IBSRequestAction.target_package,
                    IBSRequestAction.target_release_project,
                    IBSRequestAction.logical_package,
                    IBSRequestAction.codestream_name,
                    IBSRequestAction.incident_number,
                    IBSRequestAction.accepted_revision,
                    IBSRequestAction.accepted_srcmd5,
                ).join(IBSRequest, IBSRequest.id == IBSRequestAction.ibs_request_id)
            )
            links = await db.execute(
                select(
                    IBSRequest.request_number,
                    Ticket.sequence_id,
                    TicketPackage.package_name,
                    TicketPackageTrack.reference,
                )
                .select_from(IBSRequestActionTrack)
                .join(
                    IBSRequestAction,
                    IBSRequestAction.id == IBSRequestActionTrack.ibs_request_action_id,
                )
                .join(IBSRequest, IBSRequest.id == IBSRequestAction.ibs_request_id)
                .join(
                    TicketPackageTrack,
                    TicketPackageTrack.id
                    == IBSRequestActionTrack.ticket_package_track_id,
                )
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            )
            return (
                sorted(tuple(row) for row in actions),
                {(number, (n, p, r)) for number, n, p, r in links},
            )

        actions, links = read(loaded.url, reader)

        # Every request has exactly one action.
        assert actions == [
            (number, *IBS_ACTIONS[number]) for number in sorted(IBS_ACTIONS)
        ]
        # Each action is correlated to the SP7 track of its Ticket's package.
        assert links == {
            (number, (ticket, IBS_ACTIONS[number][6], SP7_UPDATE))
            for number, (_, ticket, _, _, _) in IBS_REQUESTS.items()
        }


class TestGitPullRequests:
    def test_pull_requests(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> dict[tuple[str, int], tuple[Any, ...]]:
            rows = await db.execute(
                select(
                    GitTrackPullRequest.repository,
                    GitTrackPullRequest.number,
                    GitTrackPullRequest.pull_request_type,
                    Ticket.sequence_id,
                    TicketPackage.package_name,
                    TicketPackageTrack.reference,
                    GitTrackPullRequest.upstream_created_at,
                    GitTrackPullRequest.state,
                    GitTrackPullRequest.upstream_closed_at,
                )
                .join(
                    TicketPackageTrack,
                    TicketPackageTrack.id
                    == GitTrackPullRequest.ticket_package_track_id,
                )
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            )
            return {(row[0], row[1]): tuple(row[2:]) for row in rows}

        assert read(loaded.url, reader) == {
            key: (
                kind,
                ticket,
                package,
                GIT_16,
                loaded.ago(opened),
                state,
                None if closed is None else loaded.ago(closed),
            )
            for key, (kind, ticket, package, opened, state, closed) in (
                GIT_PULL_REQUESTS.items()
            )
        }

    def test_fix_evidence_counts(self, loaded: Loaded) -> None:
        async def reader(db: AsyncSession) -> dict[tuple[int, str], int | None]:
            rows = await db.execute(
                select(
                    Ticket.sequence_id,
                    TicketPackage.package_name,
                    TicketPackageTrack.fix_evidence_count,
                )
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
                .where(TicketPackageTrack.workflow_type == WorkflowType.GIT.value)
            )
            return {(n, name): count for n, name, count in rows}

        counts = read(loaded.url, reader)

        assert {
            key: count
            for key, count in counts.items()
            if key in GIT_FIX_EVIDENCE_COUNTS
        } == GIT_FIX_EVIDENCE_COUNTS
        # No other Git track was observed (Git Pull Requests).
        assert {
            count for key, count in counts.items() if key not in GIT_FIX_EVIDENCE_COUNTS
        } == {None}


def test_references(loaded: Loaded) -> None:
    async def reader(
        db: AsyncSession,
    ) -> set[tuple[int, str, str | None, str | None, str]]:
        rows = await db.execute(
            select(
                Ticket.sequence_id,
                TicketReference.url,
                TicketReference.title,
                TicketReference.type,
                TicketReference.source,
            ).join(Ticket, Ticket.id == TicketReference.ticket_id)
        )
        return {(n, url, title, kind, source) for n, url, title, kind, source in rows}

    assert read(loaded.url, reader) == REFERENCES


def test_every_audit_trail_holds_events(loaded: Loaded) -> None:
    """Every audit trail of the application, derived from the event models
    so that a new trail is covered without a change here."""
    trails = {
        mapper.local_table.name
        for mapper in Base.registry.mappers
        if isinstance(mapper.local_table, Table)
        and issubclass(mapper.class_, AuditEventMixin)
        and mapper.class_.__module__.startswith("app.")
    }
    counts = read(loaded.url, table_counts)

    assert trails >= {
        "ticket_audit_event",
        "identity_audit_event",
        "fetcher_audit_event",
        "setting_audit_event",
        "cna_audit_event",
    }
    assert {trail for trail in trails if counts[trail] == 0} == set()


def test_repeated_load_is_refused_and_changes_nothing(loaded: Loaded) -> None:
    before = read(loaded.url, table_counts)

    with production_registries(), pytest.raises(ExampleDatasetNotEmptyError):
        load(loaded.url)

    assert read(loaded.url, table_counts) == before


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------


class TestCoverageViolations:
    """Self-tests of `coverage_violations()` on synthetic inputs."""

    def test_no_violation(self) -> None:
        assert coverage_violations({"a", "b", "c"}, {"a", "b"}, {"c"}) == []

    def test_uncovered_item_without_exception_fails(self) -> None:
        assert coverage_violations({"a", "b"}, {"a"}, set()) == ["b: not covered"]

    def test_covered_item_in_exception_list_fails(self) -> None:
        assert coverage_violations({"a", "b"}, {"a", "b"}, {"b"}) == [
            "b: covered but excepted"
        ]

    def test_exception_naming_no_item_fails(self) -> None:
        assert coverage_violations({"a"}, {"a"}, {"z"}) == ["z: excepted but unknown"]

    def test_covered_values_outside_the_universe_are_ignored(self) -> None:
        assert coverage_violations({"a"}, {"a", "z"}, set()) == []


@dataclass(frozen=True, slots=True)
class Covered:
    """The table and enumeration values that the dataset holds."""

    tables: dict[str, int]
    roles: set[str]
    users_without_roles: int
    bot_accounts: int
    ticket_statuses: set[str]
    ignore_reasons: set[str | None]
    package_statuses: set[str]
    delivery_statuses: set[str]
    workflow_types: set[str]
    pull_request_types: set[str]
    pull_request_states: set[str]
    severities: set[str | None]
    phases: set[LifecyclePhase | None]
    exploitation_levels: set[str]
    evidence_kinds: set[str]
    """The exploitation levels and evidence kinds of the automatic priority
    bases of the Tickets."""
    non_actionable_reasons: set[str]
    """The `non_actionable_reason` values of every level of the package
    trees of the Tickets."""
    ticket_event_types: set[str]


def test_dataset_covers_every_table_and_enumeration(loaded: Loaded) -> None:
    async def reader(db: AsyncSession) -> Covered:
        async def values(column: Any) -> set[Any]:
            return set((await db.scalars(select(column).distinct())).all())

        products = (await db.scalars(select(Product))).all()
        without_roles = await db.scalar(
            select(func.count())
            .select_from(User)
            .where(~select(UserRole.id).where(UserRole.user_id == User.id).exists())
        )
        bot_accounts = await db.scalar(
            select(func.count()).select_from(User).where(User.bot.is_(True))
        )
        caller = await _caller(db, "jdoe")
        items = (
            await ticket_service.list_tickets(db, caller=caller, per_page=100)
        ).items
        bases = [item.priority_basis for item in items]
        reasons: set[str] = set()
        for item in items:
            for package in await package_service.get_ticket_packages(
                db,
                ticket_id=item.ticket_id,
                caller=caller,
                evaluation_date=loaded.today,
                evaluation_instant=loaded.now,
            ):
                reasons |= {
                    reason.value
                    for reason in (
                        package.non_actionable_reason,
                        *(track.non_actionable_reason for track in package.tracks),
                        *(
                            product.non_actionable_reason
                            for track in package.tracks
                            for product in track.products
                        ),
                    )
                    if reason is not None
                }
        return Covered(
            tables=await table_counts(db),
            roles=await values(UserRole.role),
            users_without_roles=int(without_roles or 0),
            bot_accounts=int(bot_accounts or 0),
            ticket_statuses=await values(Ticket.status),
            ignore_reasons=await values(Ticket.ignore_reason),
            package_statuses=await values(TicketPackageTrack.status),
            delivery_statuses=await values(TicketPackageTrack.delivery_status),
            workflow_types=await values(TicketPackageTrack.workflow_type),
            pull_request_types=await values(GitTrackPullRequest.pull_request_type),
            pull_request_states=await values(GitTrackPullRequest.state),
            severities=await values(resolved_severity_expression()),
            phases={
                evaluate_product_lifecycle_phase(
                    evaluation_date=loaded.today,
                    first_customer_ship_date=product.first_customer_ship_date,
                    general_support_end_date=product.general_support_end_date,
                    extended_support_end_date=product.extended_support_end_date,
                    reactive_support_end_date=product.reactive_support_end_date,
                )
                for product in products
            },
            exploitation_levels={basis.exploitation.value for basis in bases},
            evidence_kinds={
                evidence.kind.value for basis in bases for evidence in basis.evidence
            },
            non_actionable_reasons=reasons,
            ticket_event_types=await values(TicketAuditEvent.event_type),
        )

    covered = read(loaded.url, reader)

    def members(enum: Iterable[Any]) -> set[str]:
        return {str(member.value) for member in enum}

    violations = {
        "tables": coverage_violations(
            application_tables(), populated(covered.tables), TABLE_EXCEPTIONS
        ),
        "Role": coverage_violations(
            members(Role), covered.roles, ENUM_EXCEPTIONS["Role"]
        ),
        "TicketStatus": coverage_violations(
            members(TicketStatus),
            covered.ticket_statuses,
            ENUM_EXCEPTIONS["TicketStatus"],
        ),
        "TicketIgnoreReason": coverage_violations(
            members(TicketIgnoreReason),
            {r for r in covered.ignore_reasons if r is not None},
            ENUM_EXCEPTIONS["TicketIgnoreReason"],
        ),
        "PackageStatus": coverage_violations(
            members(PackageStatus),
            covered.package_statuses,
            ENUM_EXCEPTIONS["PackageStatus"],
        ),
        "DeliveryStatus": coverage_violations(
            members(DeliveryStatus),
            covered.delivery_statuses,
            ENUM_EXCEPTIONS["DeliveryStatus"],
        ),
        "WorkflowType": coverage_violations(
            members(WorkflowType),
            covered.workflow_types,
            ENUM_EXCEPTIONS["WorkflowType"],
        ),
        "GitPullRequestType": coverage_violations(
            members(GitPullRequestType),
            covered.pull_request_types,
            ENUM_EXCEPTIONS["GitPullRequestType"],
        ),
        "GitPullRequestState": coverage_violations(
            members(GitPullRequestState),
            covered.pull_request_states,
            ENUM_EXCEPTIONS["GitPullRequestState"],
        ),
        "Severity": coverage_violations(
            members(Severity),
            {s for s in covered.severities if s is not None},
            ENUM_EXCEPTIONS["Severity"],
        ),
        "LifecyclePhase": coverage_violations(
            members(LifecyclePhase),
            {p.value for p in covered.phases if p is not None},
            ENUM_EXCEPTIONS["LifecyclePhase"],
        ),
        "ExploitationLevel": coverage_violations(
            members(ExploitationLevel),
            covered.exploitation_levels,
            ENUM_EXCEPTIONS["ExploitationLevel"],
        ),
        "ExploitationEvidenceKind": coverage_violations(
            members(ExploitationEvidenceKind),
            covered.evidence_kinds,
            ENUM_EXCEPTIONS["ExploitationEvidenceKind"],
        ),
        "NonActionableReason": coverage_violations(
            members(NonActionableReason),
            covered.non_actionable_reasons,
            ENUM_EXCEPTIONS["NonActionableReason"],
        ),
        "TicketAuditEventType": coverage_violations(
            members(TicketAuditEventType),
            covered.ticket_event_types,
            ENUM_EXCEPTIONS["TicketAuditEventType"],
        ),
    }
    assert violations == {name: [] for name in violations}
    assert covered.users_without_roles >= 1
    assert covered.bot_accounts >= 1
    assert None in covered.severities  # an unresolved Ticket severity
    assert None in covered.phases  # an unavailable lifecycle phase


# ---------------------------------------------------------------------------
# Isolation and progress
# ---------------------------------------------------------------------------


def test_load_is_isolated_and_reports_its_steps(server: URL) -> None:
    """No outbound HTTP, Redis, or Celery publication, and no commit with a
    registered post-commit effect; the progress receives every step."""
    progress = Progress()
    commits: list[AsyncSession] = []
    violations: list[str] = []
    real_commit = AsyncSession.commit

    async def checked_commit(session: AsyncSession) -> None:
        # The loader detaches callbacks and rolls back before any commit it
        # owns, so for its own commits this spy confirms that the load's
        # check passed (the registered-effect tests prove that the check
        # detects an effect); it also covers the self-committing catalog
        # publications.
        commits.append(session)
        if pending_ticket_convergence_effects(session) != ():
            violations.append("Ticket convergence effect at commit")
        if session.info.get("post_commit_callbacks"):
            violations.append("post-commit callback at commit")
        await real_commit(session)

    with production_registries(), dataset_database(server) as url:
        with pytest.MonkeyPatch.context() as patch:
            guard = OutboundGuard((DatabaseEndpoint.from_url(server),))
            guard.install(patch)
            publications = record_publications(patch)
            patch.setattr(AsyncSession, "commit", checked_commit)
            load(url, progress)
        statuses = read(url, ticket_statuses)

    assert guard.attempts == []
    assert publications.calls == []
    assert violations == []
    assert len(commits) >= progress.committed > 0
    assert progress.steps == [
        event
        for step in STEP_NAMES
        for event in (("started", step), ("completed", step))
    ]
    assert len(statuses) == len(TICKETS)


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------

FICTIONAL_PASSWORD_HASH: Final = "$2b$12$" + "a" * 53
"""Fictional bcrypt-shaped value; never a real hash."""


def guard_row(model: str) -> User | Ticket | CVE | Product:
    """One row of `model` that makes a database non-empty."""
    if model == "User":
        return User(
            username="fgreen",
            email="frank.green@example.com",
            full_name="Frank Green",
            password_hash=FICTIONAL_PASSWORD_HASH,
        )
    if model == "Ticket":
        return Ticket(severity_manual=Severity.HIGH.value)
    if model == "CVE":
        return CVE(cve_id="CVE-2099-9001")
    return Product(
        name="FLES",
        version="99.0",
        display_name="Fictional Linux Enterprise Server 99.0",
        cpe="cpe:/o:example:fles:99.0",
        catalog_last_seen_at=datetime.now(UTC),
    )


@pytest.mark.parametrize("model", ["User", "Ticket", "CVE", "Product"])
def test_guard_refuses_a_non_empty_database(empty: str, model: str) -> None:
    row = guard_row(model)
    row_type = type(row)

    async def insert(db: AsyncSession) -> uuid.UUID:
        db.add(row)
        await db.commit()
        return row.id

    async def remove(db: AsyncSession) -> None:
        await db.execute(delete(row_type).where(row_type.id == row_id))
        await db.commit()

    row_id = read(empty, insert)
    try:
        before = read(empty, table_counts)
        assert before[row_type.__tablename__] == 1
        # The migrations seed the system settings; they stay unchanged.
        assert before["system_setting"] > 0

        with production_registries(), pytest.raises(ExampleDatasetNotEmptyError):
            load(empty)

        assert read(empty, table_counts) == before
    finally:
        read(empty, remove)


# ---------------------------------------------------------------------------
# Failure and interruption
# ---------------------------------------------------------------------------

IDENTITY_TABLES: Final = {"user", "user_role", "identity_audit_event", "system_setting"}
"""The populated tables after the `Users` step; `system_setting` is seeded
by the migrations."""


class InjectedFailureError(Exception):
    """A fictional failure injected into a delegated service."""


def users_step(committed: int) -> list[tuple[str, ...]]:
    """The progress of a completed `Users` step."""
    return [("started", "Users"), *[("committed",)] * committed, ("completed", "Users")]


async def identity_state(
    db: AsyncSession,
) -> tuple[dict[str, bool], list[str], str | None, dict[str, int]]:
    users = {user.username: user.active for user in await db.scalars(select(User))}
    events = await db.scalars(
        select(IdentityAuditEvent.event_type).order_by(
            IdentityAuditEvent.created_at, IdentityAuditEvent.id
        )
    )
    return users, list(events), await setting_value(db), await table_counts(db)


def test_failure_keeps_the_operations_committed_before_it(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = InjectedFailureError("fictional failure")

    async def fail(*args: Any, **kwargs: Any) -> str:
        raise error

    monkeypatch.setattr(settings_service, "update_default_cvss_version", fail)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(InjectedFailureError) as raised:
            load(url, progress)
        users, events, value, counts = read(url, identity_state)

    assert raised.value is error
    # The nine user creations committed; the failing step started and did
    # not complete. `eblack` is deactivated only by the Ticket work.
    assert progress.events == [*users_step(9), ("started", "System settings")]
    assert users == dict.fromkeys(USERS, True)
    assert events.count("user_deactivated") == 0
    # Nothing of the failed or later steps exists.
    assert value == "3.1"
    assert populated(counts) == IDENTITY_TABLES


def test_failure_of_the_first_operation_commits_nothing(
    empty: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = InjectedFailureError("fictional failure")

    async def fail(*args: Any, **kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(user_service, "create_user", fail)
    progress = Progress()
    before = read(empty, table_counts)

    with production_registries(), pytest.raises(InjectedFailureError) as raised:
        load(empty, progress)

    assert raised.value is error
    assert progress.events == [("started", "Users")]
    assert progress.committed == 0
    assert read(empty, table_counts) == before


def test_failed_catalog_publication_propagates_and_publishes_nothing(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A catalog publication owns its transaction; its failure propagates
    unchanged and leaves no Product, while the earlier steps remain."""
    error = InjectedFailureError("fictional failure")

    async def fail(*args: Any, **kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(example_dataset, "publish_snapshot", fail)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(InjectedFailureError) as raised:
            load(url, progress)
        counts = read(url, table_counts)

    assert raised.value is error
    assert progress.steps[-1] == ("started", "Product catalog")
    assert progress.events[-1] != ("committed",)
    assert counts["product"] == 0
    assert counts["product_repository"] == 0
    assert counts["user"] == len(USERS)
    assert counts["fetcher_config"] > 0


def test_failed_package_name_publication_propagates_and_publishes_nothing(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The package name publication owns its transaction; its failure
    propagates unchanged and leaves no name, while the catalog remains."""
    error = InjectedFailureError("fictional failure")

    async def fail(*args: Any, **kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(example_dataset, "publish_maintained_packages", fail)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(InjectedFailureError) as raised:
            load(url, progress)
        counts = read(url, table_counts)

    assert raised.value is error
    assert progress.steps[-1] == ("started", "Package names")
    assert progress.events[-1] != ("committed",)
    assert counts["maintained_package"] == 0
    assert counts["product"] == len(PRODUCTS)
    assert counts["ticket"] == 0


def test_interruption_before_commit_rolls_back_that_operation_only(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = user_service.create_user
    last = list(USERS)[-1]

    async def interrupted(db: AsyncSession, *args: Any, **kwargs: Any) -> Any:
        created = await real(db, *args, **kwargs)  # flushes the creation
        if kwargs["username"] == last:
            raise SystemExit(143)
        return created

    monkeypatch.setattr(user_service, "create_user", interrupted)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(SystemExit) as raised:
            load(url, progress)
        users, events, value, counts = read(url, identity_state)

    assert raised.value.code == 143
    # The creation of the last user rolled back; the eight before it remain.
    assert progress.events == [("started", "Users"), *[("committed",)] * 8]
    assert users == dict.fromkeys(list(USERS)[:-1], True)
    assert sorted(events) == sorted(["user_created"] * 8 + ["role_added"] * 6)
    assert value == "3.1"
    assert populated(counts) == IDENTITY_TABLES


# ---------------------------------------------------------------------------
# Registered effect
# ---------------------------------------------------------------------------


async def _no_effect() -> None:
    pass


def test_registered_post_commit_callback_rolls_back_the_operation(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = settings_service.update_default_cvss_version

    async def registering(db: AsyncSession, **kwargs: Any) -> str:
        result = await real(db, **kwargs)
        register_post_commit_callback(db, _no_effect)
        return result

    monkeypatch.setattr(settings_service, "update_default_cvss_version", registering)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(ExampleDatasetEffectError):
            load(url, progress)
        users, _, value, counts = read(url, identity_state)

    assert progress.events == [*users_step(9), ("started", "System settings")]
    # The first setting change rolled back: no change and no setting event.
    assert value == "3.1"
    assert counts["setting_audit_event"] == 0
    assert populated(counts) == IDENTITY_TABLES
    assert users == dict.fromkeys(USERS, True)


def test_registered_ticket_convergence_rolls_back_the_operation(
    server: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = ticket_service.ignore_ticket

    async def registering(db: AsyncSession, **kwargs: Any) -> Ticket:
        ticket = await real(db, **kwargs)
        register_ticket_convergence(db, kwargs["ticket_id"])
        return ticket

    monkeypatch.setattr(ticket_service, "ignore_ticket", registering)
    progress = Progress()
    with production_registries(), dataset_database(server) as url:
        with pytest.raises(ExampleDatasetEffectError):
            load(url, progress)
        statuses = read(url, ticket_statuses)

    assert progress.steps == [
        *(
            event
            for step in STEP_NAMES[:-1]
            for event in (("started", step), ("completed", step))
        ),
        ("started", "Ticket work"),
    ]
    assert progress.events[-1] == ("committed",)
    # SNTL-17 stays `New`; the Ticket work before it is committed.
    assert statuses[17] == TicketStatus.NEW.value
    assert statuses[16] == TicketStatus.RESOLVED.value
