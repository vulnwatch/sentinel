"""The fictional example dataset and its loader.

Implements docs/features/platform/example-dataset.md (Loading Rules,
Service, Dataset Content). `load_example_dataset()` is a service-owned
orchestration boundary: it receives the session factory, applies the
Empty-Database Guard in its own read session, and runs every dataset
operation in its own session and transaction, which it commits before the
next one begins. The three catalog publications and the package name
publication commit their own transactions (product-catalog.md, Catalog
Publication Boundaries; maintained-package-names.md, Publication Boundary).

Every operation is an existing service operation, called as the actor of
Dataset Content reaches it in real use: a user-attributed operation passes
the dataset user with that user's consumer caller context (its identity and
effective scope), and a system operation passes no acting user. The only
writes of the load itself are the run records of Fetcher Runs and CVE Source
Records and the creation times of Aged Tickets, which no service operation
writes; they create no audit event. Before
committing an operation whose transaction it owns, the load verifies that
the transaction registered no post-commit effect and no Ticket convergence
effect; a registered effect rolls the operation back and raises
`ExampleDatasetEffectError`. The load performs no network I/O, uses no
Redis or Celery broker, and does not apply the RedBeat propagation that
`update_fetcher_config()` returns.

The dataset is static data of this module. Every identifier in it is
fictional (docs/conventions.md, Example Data in Documentation); email
addresses and URLs use the `example.com` domain.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Final, Literal, Protocol

from pydantic import MISSING
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.enums import (
    CVEExternalIdentifierSource,
    CVESourceFetchStatus,
    CVESourceType,
    CveState,
    DeliveryStatus,
    FetcherRunStatus,
    FetcherRunTriggeredBy,
    GitPullRequestState,
    GitPullRequestType,
    IBSRequestActionType,
    IBSRequestState,
    PackageStatus,
    ProductReleaseEvidence,
    ReferenceType,
    Role,
    Severity,
    SSVCAutomatable,
    SSVCExploitation,
    SSVCTechnicalImpact,
    TicketIgnoreReason,
    TicketPriority,
    WorkflowType,
)
from app.core.exceptions import ServiceError
from app.core.identifiers import format_ticket_id
from app.core.permissions import get_effective_scope
from app.database import detach_post_commit_callbacks
from app.models.cna import CNA
from app.models.cve import CVE
from app.models.fetcher_run import FetcherRun
from app.models.product import Product
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.models.user import User
from app.services import (
    cna_service,
    cve_service,
    fetcher_bootstrap,
    fetcher_operations,
    package_service,
    reference_service,
    ticket_mutations,
    ticket_service,
    user_service,
)
from app.services import settings as settings_service
from app.services.base_fetcher import FETCHER_REGISTRY
from app.services.cve_ingest import (
    AffectedVersionEntry,
    AffectedVersionOperation,
    AffectedVersionScopeOperation,
    CNAEntry,
    CVEIngestPayload,
    CVSSAssessmentEntry,
    CWEEntry,
    EPSSEntry,
    ExternalIdentifierEntry,
    KEVEntry,
    SSVCEntry,
)
from app.services.packages.git_track_release import (
    GitTrackObservation,
    PullRequestRow,
    apply_git_track_observation,
)
from app.services.packages.ibs_request_identity import action_key
from app.services.packages.ibs_request_observation import (
    ActionWrite,
    Observation,
    RequestWrite,
)
from app.services.packages.ibs_request_reconciliation import (
    apply_ibs_request_observation,
)
from app.services.packages.maintained_package_names import (
    publish_maintained_packages,
)
from app.services.packages.sync_aimaas_lifecycle import (
    LifecycleDates,
    publish_lifecycle_dates,
)
from app.services.packages.sync_aimaas_thresholds import publish_thresholds
from app.services.packages.sync_smelt_products import (
    CatalogProduct,
    publish_snapshot,
)
from app.services.reference_service import (
    AutomaticReferenceInput,
    ManualReferenceCreateInput,
    ManualReferenceUpdateInput,
)
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
)
from app.services.ticket_visibility import TicketCaller

__all__ = [
    "PASSWORD",
    "STEPS",
    "ExampleDatasetEffectError",
    "ExampleDatasetNotEmptyError",
    "ExampleDatasetProgress",
    "ExampleDatasetServiceError",
    "load_example_dataset",
]


# ---------------------------------------------------------------------------
# Exceptions and progress (Service)
# ---------------------------------------------------------------------------


class ExampleDatasetServiceError(ServiceError):
    """Base class of every exception owned by this module. No exception of
    this module reaches an API handler."""


class ExampleDatasetNotEmptyError(ExampleDatasetServiceError):
    """The database is not empty (Empty-Database Guard)."""

    def __init__(self) -> None:
        super().__init__(
            "The database is not empty. The example dataset loads only into "
            "a newly created database."
        )


class ExampleDatasetEffectError(ExampleDatasetServiceError):
    """An operation of the load registered a post-commit effect; the
    operation has rolled back (Isolation)."""

    def __init__(self) -> None:
        super().__init__(
            "An operation of the example dataset registered a post-commit effect."
        )


class ExampleDatasetProgress(Protocol):
    """Receives the progress of a load, which the command turns into its
    step report."""

    def step_started(self, step: str) -> None:
        """`step` (one of `STEPS`) begins."""

    def step_completed(self, step: str) -> None:
        """`step` completed."""

    def operation_committed(self) -> None:
        """One dataset operation committed."""


class _NoProgress:
    def step_started(self, step: str) -> None:
        pass

    def step_completed(self, step: str) -> None:
        pass

    def operation_committed(self) -> None:
        pass


USERS_STEP: Final = "Users"
SETTINGS_STEP: Final = "System settings"
FETCHERS_STEP: Final = "Fetchers"
CATALOG_STEP: Final = "Product catalog"
PACKAGE_NAMES_STEP: Final = "Package names"
TICKETS_STEP: Final = "CVEs and tickets"
WORK_STEP: Final = "Ticket work"
STEPS: Final = (
    USERS_STEP,
    SETTINGS_STEP,
    FETCHERS_STEP,
    CATALOG_STEP,
    PACKAGE_NAMES_STEP,
    TICKETS_STEP,
    WORK_STEP,
)
"""The steps of a load, in order (Steps and Transactions)."""


# ---------------------------------------------------------------------------
# Dataset Content
# ---------------------------------------------------------------------------

PASSWORD: Final = "example-dataset-password"  # noqa: S105 — public by design (example-dataset.md, Credentials)
"""The local password of every dataset user (Credentials)."""

_MANUAL_ORIGIN: Final = "_manual"


@dataclass(frozen=True, slots=True)
class _User:
    username: str
    full_name: str
    email: str
    roles: tuple[Role, ...]
    bot: bool = False


_ADMIN: Final = "jdoe"
_USERS: Final = (
    _User("jdoe", "John Doe", "john.doe@example.com", (Role.ADMIN,)),
    _User(
        "asmith",
        "Alice Smith",
        "alice.smith@example.com",
        (Role.VULNERABILITY_ANALYST,),
    ),
    _User(
        "bwilson",
        "Bob Wilson",
        "bob.wilson@example.com",
        (Role.VULNERABILITY_ANALYST,),
    ),
    _User(
        "cwhite",
        "Carol White",
        "carol.white@example.com",
        (Role.RESTRICTED_ANALYST,),
    ),
    _User("dbrown", "Dave Brown", "dave.brown@example.com", ()),
    _User(
        "eblack", "Eve Black", "eve.black@example.com", (Role.VULNERABILITY_ANALYST,)
    ),
    _User(
        "security-scanner",
        "Security Scanner",
        "security-scanner@example.com",
        (Role.RESTRICTED_ANALYST,),
        bot=True,
    ),
    _User("ghill", "Grace Hill", "grace.hill@example.com", ()),
    _User("hgray", "Hannah Gray", "hannah.gray@example.com", ()),
)
_EMAILS: Final[frozendict[str, str]] = frozendict(
    {user.username: user.email for user in _USERS}
)
_INACTIVE: Final = "eblack"
"""Takes `SNTL-9` and ignores `SNTL-17`, then is deactivated by the Ticket
work (Tickets)."""
_BOT: Final = "security-scanner"
"""The bot account (Users), which adds the manual reference of `SNTL-10`."""
_DEACTIVATION_REASON: Final = "example dataset"

_CVSS_VERSION_CHANGES: Final[tuple[Literal["3.1", "4.0"], ...]] = ("4.0", "3.1")
"""`update_default_cvss_version()` targets: from `3.1` to `4.0` and back."""


@dataclass(frozen=True, slots=True)
class _Product:
    cpe: str
    name: str
    version: str
    display_name: str
    repositories: tuple[str, ...]
    """The update repository, then any `SUSE:Products:` repository (Product
    Catalog)."""
    lifecycle: tuple[int | None, int | None, int | None, int | None] | None
    """FCS, GS end, ES end, and RS end in days from `D`; `None` for none."""
    cvss_threshold: Decimal | None = None


_SERVER_16: Final = "cpe:/o:example:fles:16.0"
_SERVER_15_SP7: Final = "cpe:/o:example:fles:15:sp7"
_LTSS_15_SP5: Final = "cpe:/o:example:fles-ltss:15:sp5"
_LTSS_15_SP4: Final = "cpe:/o:example:fles-ltss:15:sp4"
_SERVER_15_SP3: Final = "cpe:/o:example:fles:15:sp3"
_SERVER_17: Final = "cpe:/o:example:fles:17.0"
_MICRO_6_2: Final = "cpe:/o:example:fles-micro:6.2"
_SERVER_16_UPDATES: Final = "SUSE:Updates:FLES:16.0:x86_64"
_SERVER_16_PRODUCTS: Final = "SUSE:Products:FLES:16.0:x86_64"

_PRODUCTS: Final = (
    _Product(
        _SERVER_16,
        "FLES",
        "16.0",
        "Fictional Linux Enterprise Server 16.0",
        # `SUSE:Products:FLES:16.0:x86_64` is the Product repository of
        # `Server 16.0` whose builds Git Product release detection reads.
        (_SERVER_16_UPDATES, _SERVER_16_PRODUCTS),
        (-365, 1825, None, None),
    ),
    _Product(
        _SERVER_15_SP7,
        "FLES",
        "15-SP7",
        "Fictional Linux Enterprise Server 15 SP7",
        ("SUSE:Updates:FLES:15-SP7:x86_64",),
        (-730, 365, None, None),
    ),
    _Product(
        _LTSS_15_SP5,
        "FLES-LTSS",
        "15-SP5",
        "Fictional Linux Enterprise Server LTSS 15 SP5",
        ("SUSE:Updates:FLES-LTSS:15-SP5:x86_64",),
        (-1460, -365, 730, None),
        Decimal("7.0"),
    ),
    _Product(
        _LTSS_15_SP4,
        "FLES-LTSS",
        "15-SP4",
        "Fictional Linux Enterprise Server LTSS 15 SP4",
        ("SUSE:Updates:FLES-LTSS:15-SP4:x86_64",),
        (-1825, -730, -30, 365),
    ),
    _Product(
        _SERVER_15_SP3,
        "FLES",
        "15-SP3",
        "Fictional Linux Enterprise Server 15 SP3",
        ("SUSE:Updates:FLES:15-SP3:x86_64",),
        (-2555, -1460, -365, None),
    ),
    _Product(
        _SERVER_17,
        "FLES",
        "17.0",
        "Fictional Linux Enterprise Server 17.0",
        # `SUSE:Products:FLES:17.0:x86_64` is the pool repository of
        # `Server 17.0`, which holds its upcoming first customer shipment.
        ("SUSE:Updates:FLES:17.0:x86_64", "SUSE:Products:FLES:17.0:x86_64"),
        (180, 2000, None, None),
    ),
    _Product(
        _MICRO_6_2,
        "FLES-Micro",
        "6.2",
        "Fictional Linux Enterprise Micro 6.2",
        ("SUSE:Updates:FLES-Micro:6.2:x86_64",),
        None,
    ),
)

_NVD: Final = CVESourceType.NVD
_MITRE: Final = CVESourceType.MITRE


@dataclass(frozen=True, slots=True)
class _CVE:
    cve_id: str
    first: CVESourceType | None
    """The source of the first ingestion; `None` for a manual creation."""
    nvd_vector: str | None = None
    cwe: str | None = None
    rejected: bool = False


_CVES: Final = (
    _CVE(
        "CVE-2099-0001", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-787"
    ),
    _CVE(
        "CVE-2099-0002", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "CWE-79"
    ),
    _CVE(
        "CVE-2099-0003", _NVD, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-200"
    ),
    _CVE("CVE-2099-0004", _NVD, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    _CVE("CVE-2099-0005", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
    _CVE("CVE-2099-0006", _MITRE),
    _CVE(
        "CVE-2099-0007",
        _NVD,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    ),
    _CVE("CVE-2099-0008", _MITRE, rejected=True),
    _CVE(
        "CVE-2099-0009", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-22"
    ),
    _CVE("CVE-2099-0010", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    _CVE(
        "CVE-2099-0011", _NVD, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-416"
    ),
    _CVE("CVE-2099-0012", _NVD, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    _CVE(
        "CVE-2099-0013", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-400"
    ),
    _CVE(
        "CVE-2099-0014", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "CWE-787"
    ),
    _CVE("CVE-2099-0015", _NVD, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    _CVE(
        "CVE-2099-0016", _NVD, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-125"
    ),
    _CVE("CVE-2099-0017", _NVD, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    _CVE(
        "CVE-2099-0018", None, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-287"
    ),
    _CVE("CVE-2099-0019", None, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    _CVE("CVE-2099-0020", None, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    _CVE("CVE-2099-0021", _NVD, "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    _CVE("CVE-2099-0022", _NVD, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    _CVE("CVE-2099-0023", _NVD, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    _CVE("CVE-2099-0024", _NVD, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    _CVE("CVE-2099-0025", None, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    _CVE("CVE-2099-0026", _MITRE),
    _CVE("CVE-2099-0027", None, rejected=True),
)
_CVE_DATA: Final[frozendict[str, _CVE]] = frozendict({cve.cve_id: cve for cve in _CVES})

_FIRST_BEFORE_MANUAL: Final = tuple(f"CVE-2099-{n:04d}" for n in range(1, 18))
_FIRST_AFTER_MANUAL: Final = tuple(f"CVE-2099-{n:04d}" for n in range(21, 25))
_NVD_AFTER_MANUAL: Final = (
    "CVE-2099-0018",
    "CVE-2099-0019",
    "CVE-2099-0020",
    "CVE-2099-0025",
)
_MITRE_FURTHER: Final = ("CVE-2099-0009", "CVE-2099-0010", "CVE-2099-0013")
_UNDER_POLICY: Final = "CVE-2099-0026"
"""The CVE whose first ingestion, after the policy of its CNA is set,
creates `SNTL-28` and ignores it with the reason `cna_policy` (CVEs, step
9)."""
_REJECTED_LATER: Final = "CVE-2099-0027"
"""The CVE of the manual `SNTL-31`, which its MITRE ingestion rejects while
the Ticket is in `Analysis` (CVEs, step 11)."""


@dataclass(frozen=True, slots=True)
class _CNAMetadata:
    """The organization name, types, and scope of a CNA, as the CNA list
    supplies them (CNAs)."""

    organization_name: str
    types: tuple[str, ...]
    scope: str


@dataclass(frozen=True, slots=True)
class _CNA:
    org_id: uuid.UUID
    short_name: str | None
    cve_ids: tuple[str, ...]
    """The CVEs whose MITRE ingestions supply this CNA as their owner."""
    metadata: _CNAMetadata | None = None


_CNAS: Final = (
    _CNA(
        uuid.UUID("00000000-0000-4000-8000-0000000000a1"),
        "example",
        ("CVE-2099-0008", "CVE-2099-0009", "CVE-2099-0010", "CVE-2099-0027"),
        _CNAMetadata(
            "Example Corporation", ("Vendor",), "Example Corporation products only."
        ),
    ),
    _CNA(
        uuid.UUID("00000000-0000-4000-8000-0000000000a2"),
        "fictional-plugins",
        ("CVE-2099-0006", "CVE-2099-0026"),
        _CNAMetadata(
            "Fictional Plugin Foundation",
            ("Open Source", "Researcher"),
            "Plugins of the fictional plugin directory.\n"
            "Plugin list: https://plugins.example.com",
        ),
    ),
    _CNA(uuid.UUID("00000000-0000-4000-8000-0000000000a3"), None, ("CVE-2099-0013",)),
)
"""The fictional CNAs (CNAs); the third has no short name and therefore no
metadata."""
_CNA_OF: Final[frozendict[str, _CNA]] = frozendict(
    {cve_id: cna for cna in _CNAS for cve_id in cna.cve_ids}
)
_AUTO_IGNORE_CHANGES: Final = (
    (uuid.UUID("00000000-0000-4000-8000-0000000000a1"), True),
    (uuid.UUID("00000000-0000-4000-8000-0000000000a1"), False),
    (uuid.UUID("00000000-0000-4000-8000-0000000000a2"), True),
)
"""The `set_cna_auto_ignore()` operations of `jdoe`, in order (CNAs):
`example` enabled and disabled, then `fictional-plugins` enabled."""
_KEV_ADDED: Final[frozendict[str, int]] = frozendict({"CVE-2099-0001": -2})
"""KEV date added, in days from `D`."""
_EPSS: Final[frozendict[str, tuple[str, str]]] = frozendict(
    {
        "CVE-2099-0001": ("0.94", "0.99"),
        "CVE-2099-0002": ("0.12", "0.85"),
        "CVE-2099-0007": ("0.45", "0.97"),
        "CVE-2099-0010": ("0.38", "0.96"),
        "CVE-2099-0018": ("0.31", "0.92"),
    }
)
"""EPSS score and percentile, assessed `D - 1`."""
_GHSA: Final[frozendict[str, str]] = frozendict(
    {
        "CVE-2099-0009": "GHSA-8m3w-4xq7-pf2c",
        "CVE-2099-0010": "GHSA-2c4f-7h9j-mqrv",
    }
)
_OSV: Final = ("CVE-2099-0009",)

# Affected versions of CVE-2099-0009 (CVEs): each scope carries the fields
# that the mapping of its source produces (cve-record-parser.md;
# cve-sync-ghsa.md; cve-sync-osv.md).
_TAR_REPO: Final = "https://git.example.com/fictional-tar"
_TAR_CNA_ELEMENT: Final[frozendict[str, str | tuple[str, ...]]] = frozendict(
    {
        "vendor": "Example",
        "product": "fictional-tar",
        "collection_url": "https://packages.example.com",
        "package_name": "fictional-tar",
        "repo": _TAR_REPO,
        "program_files": ("src/extract.c", "src/names.c"),
        "cpe": "cpe:2.3:a:example:fictional-tar:*:*:*:*:*:*:*:*",
        "default_status": "unaffected",
    }
)
_TAR_CNA_ENTRIES: Final = (
    AffectedVersionEntry.model_validate(
        _TAR_CNA_ELEMENT
        | {
            "version": "1.0",
            "version_type": "semver",
            "version_end": "1.5",
            "version_end_inclusive": False,
            "status": "affected",
        }
    ),
    AffectedVersionEntry.model_validate(
        _TAR_CNA_ELEMENT
        | {"version": "1.5", "version_type": "semver", "status": "unaffected"}
    ),
)
_TAR_ADP_ELEMENT: Final[frozendict[str, str]] = frozendict(
    {
        "vendor": "example",
        "product": "fictional_tar",
        "cpe": "cpe:2.3:a:example:fictional_tar:*:*:*:*:*:*:*:*",
        "default_status": "unknown",
    }
)
_TAR_ADP_ENTRIES: Final = (
    AffectedVersionEntry.model_validate(
        _TAR_ADP_ELEMENT
        | {
            "version": "1.0",
            "version_type": "custom",
            "version_end": "1.4.2",
            "version_end_inclusive": True,
            "status": "affected",
        }
    ),
    AffectedVersionEntry.model_validate(
        _TAR_ADP_ELEMENT
        | {"version": "2.0.0-rc1", "version_type": "custom", "status": "unknown"}
    ),
)
_TAR_GHSA_ENTRIES: Final = (
    AffectedVersionEntry(
        product="fictional-tar",
        package_name="fictional-tar",
        ecosystem="npm",
        repo=_TAR_REPO,
        version="1.0.0",
        version_end="1.5.0",
        version_end_inclusive=False,
    ),
)
_TAR_INTRODUCED: Final = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
_TAR_FIXED: Final = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c"
_TAR_OSV_ENTRIES: Final = (
    AffectedVersionEntry(
        repo=_TAR_REPO,
        version=_TAR_INTRODUCED,
        version_type="git",
        version_end=_TAR_FIXED,
        version_end_inclusive=False,
    ),
    AffectedVersionEntry(
        product="fictional-tar",
        package_name="fictional-tar",
        ecosystem="npm",
        package_url="pkg:npm/fictional-tar",
        version="1.0.0",
        version_end="1.5.0",
        version_end_inclusive=False,
    ),
)
_LARGE_SCOPE_CVE: Final = "CVE-2099-0013"
_LARGE_SCOPE_SIZE: Final = 500
"""The entries of the generated `cna` scope of `_LARGE_SCOPE_CVE`."""

_NVD_FETCHER: Final = "sync_nvd_cves"
"""The fetcher of the source that the automatic references represent, and
the fetcher that stays enabled until its last run (Fetchers)."""
_GHSA_FETCHER: Final = "sync_ghsa_advisories"


@dataclass(frozen=True, slots=True)
class _EarlierRun:
    """A run before the load: started `hours` before `T`, finished
    `seconds` later (Fetcher Runs and CVE Source Records)."""

    fetcher: str
    hours: int
    seconds: int
    status: FetcherRunStatus


_EARLIER_RUNS: Final = (
    _EarlierRun(_NVD_FETCHER, 48, 30, FetcherRunStatus.SUCCESS),
    _EarlierRun(_NVD_FETCHER, 24, 12, FetcherRunStatus.FAILURE),
    _EarlierRun(_GHSA_FETCHER, 6, 20, FetcherRunStatus.SUCCESS),
)
_HARD_TIME_LIMIT_SECONDS: Final = 3600
_RUN_ERROR_MESSAGE: Final = "NVD API returned HTTP 503"
"""The `FetcherError` of `sync_nvd_cves` for an HTTP 5xx page
(cve-sync-nvd.md, Sanitized error messages)."""
_RUN_ERROR_DETAIL: Final = (
    "Server error '503 Service Unavailable' for url "
    "'https://nvd.example.com/rest/json/cves/2.0'"
)
"""The chained `httpx.HTTPStatusError`, with a fictional URL."""
_RUN_ERROR_TRACEBACK: Final = (
    "Traceback (most recent call last):\n"
    '  File "fictional_nvd_fetcher.py", line 1, in execute\n'
    f"FetcherError: {_RUN_ERROR_MESSAGE}\n"
)
_LAST_RUN_SUCCEEDED: Final = 15
"""The NVD ingestions of `CVE-2099-0001` to `CVE-2099-0017`, each creating
its CVE: the successful items of the last NVD run."""
_NVD_FAILED_CVE: Final = "CVE-2099-0006"
_NVD_MISSING_CVE: Final = "CVE-2099-0008"
_AUTOMATIC_REFERENCES: Final[frozendict[str, tuple[tuple[str, str], ...]]] = frozendict(
    {
        "CVE-2099-0001": (
            ("https://www.example.com/advisories/CVE-2099-0001", "Vendor Advisory"),
            ("https://git.example.com/fictional-lib/commit/0123abc", "Patch"),
        ),
    }
)


@dataclass(frozen=True, slots=True)
class _ManualTicket:
    number: int
    """The Ticket's dataset number: `SNTL-{number}` on a new database."""
    creator: str
    cve_id: str | None = None
    severity: Severity | None = None
    confidential: bool = False
    coordinated_release_days: int | None = None
    """A confidential creation's coordinated release date `T + days`."""
    title: str | None = None
    """The Ticket's own title at creation (Tickets, the text at creation)."""
    description: str | None = None
    """The Ticket's own description at creation."""


_MANUAL_TICKETS: Final = (
    _ManualTicket(
        18,
        "asmith",
        "CVE-2099-0018",
        confidential=True,
        coordinated_release_days=14,
        title="Fictional authentication bypass in fictional-openssh",
        description=(
            "Reported privately by a fictional researcher; coordinated on a "
            "fictional distribution list."
        ),
    ),
    _ManualTicket(19, "bwilson", "CVE-2099-0019"),
    _ManualTicket(20, "cwhite", "CVE-2099-0020"),
    _ManualTicket(
        21,
        "asmith",
        severity=Severity.HIGH,
        title="Fictional memory corruption reported upstream",
        description=(
            "Reported on a fictional upstream issue tracker before any CVE was "
            "requested."
        ),
    ),
    _ManualTicket(22, "bwilson"),
)
"""The manual creations between the first ingestions (CVEs, step 4)."""
_LAST_MANUAL_TICKET: Final = _ManualTicket(
    27, "asmith", "CVE-2099-0025", confidential=True
)
"""The manual creation after the first ingestions (CVEs, step 6). Its
coordinated release date precedes the creation instant, so the Ticket work
sets it after the aging (Aged Tickets)."""
_TRAILING_MANUAL_TICKETS: Final = (
    _ManualTicket(
        29,
        "asmith",
        severity=Severity.MEDIUM,
        confidential=True,
        coordinated_release_days=21,
    ),
    _ManualTicket(30, "asmith", severity=Severity.HIGH),
    _ManualTicket(
        31,
        "bwilson",
        _REJECTED_LATER,
        title="Fictional race condition in fictional-sudo",
    ),
    _ManualTicket(32, "bwilson"),
)
"""The manual creations after the last ingestion that creates a Ticket
(CVEs, step 10)."""
_SNTL_21_TITLE: Final = "Fictional heap overflow in fictional-lz4"
"""The title that the Ticket work gives `SNTL-21` (Ticket work)."""
_SNTL_22_DESCRIPTION: Final = (
    "Reported a second time by a fictional partner; tracked in SNTL-21."
)
"""The description that the Ticket work gives the `Duplicated` `SNTL-22`."""


def _ticket_number(cve_id: str) -> int:
    """The dataset number of the Ticket that the first ingestion of
    `cve_id` creates (Tickets)."""
    n = int(cve_id.rsplit("-", 1)[1])
    return n if n <= 17 else n + 2


@dataclass(frozen=True, slots=True)
class _Track:
    reference: str
    workflow: WorkflowType
    products: tuple[str, ...]


_GIT_16: Final = "SUSE:FLFO:16.0"
_SP7_UPDATE: Final = "SUSE:FLES-15-SP7:Update"
_SP5_UPDATE: Final = "SUSE:FLES-15-SP5:Update"
_SP4_UPDATE: Final = "SUSE:FLES-15-SP4:Update"
_SP3_UPDATE: Final = "SUSE:FLES-15-SP3:Update"
_MICRO_6_2_UPDATE: Final = "SUSE:FLES-Micro-6.2:Update"
_GIT, _IBS = WorkflowType.GIT, WorkflowType.IBS


@dataclass(frozen=True, slots=True)
class _Package:
    ticket: int
    name: str
    actor: str
    tracks: tuple[_Track, ...]
    maintainers: tuple[str, ...]
    """The usernames whose emails `maintainer_emails` contains."""


_SNTL_11_MORE_PACKAGES: Final = (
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
"""The packages that `SNTL-11` holds after `fictional-curl`, more than ten
besides its first (Packages, Tracks, and Maintainers)."""

_PACKAGES: Final[frozendict[str, _Package]] = frozendict(
    {
        package.name: package
        for package in (
            _Package(
                11,
                "fictional-curl",
                "bwilson",
                (
                    _Track(_GIT_16, _GIT, (_SERVER_16, _MICRO_6_2)),
                    _Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),
                ),
                ("dbrown",),
            ),
            *(
                _Package(
                    11, name, "bwilson", (_Track(_GIT_16, _GIT, (_SERVER_16,)),), ()
                )
                for name in _SNTL_11_MORE_PACKAGES
            ),
            _Package(
                12,
                "fictional-openssl",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                ("dbrown", "ghill"),
            ),
            _Package(
                12,
                "fictional-zlib",
                "asmith",
                (_Track(_GIT_16, _GIT, (_SERVER_16, _MICRO_6_2)),),
                ("ghill",),
            ),
            _Package(
                13,
                "fictional-httpd",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                ("dbrown",),
            ),
            _Package(
                14,
                "fictional-libxml",
                "asmith",
                (
                    _Track(
                        _SP7_UPDATE, _IBS, (_SERVER_15_SP7, _LTSS_15_SP5, _SERVER_17)
                    ),
                    _Track(_MICRO_6_2_UPDATE, _IBS, (_MICRO_6_2,)),
                ),
                ("dbrown",),
            ),
            _Package(
                15,
                "fictional-sudo",
                "bwilson",
                (
                    _Track(_GIT_16, _GIT, (_SERVER_16, _MICRO_6_2)),
                    _Track(_SP4_UPDATE, _IBS, (_LTSS_15_SP4,)),
                    _Track(_SP5_UPDATE, _IBS, (_LTSS_15_SP5,)),
                ),
                (),
            ),
            _Package(
                16,
                "fictional-kernel",
                "asmith",
                (
                    _Track(_SP5_UPDATE, _IBS, (_LTSS_15_SP5, _SERVER_15_SP7)),
                    _Track(_SP3_UPDATE, _IBS, (_SERVER_15_SP3,)),
                    _Track(_SP4_UPDATE, _IBS, (_LTSS_15_SP4,)),
                ),
                (),
            ),
            _Package(
                16,
                "fictional-kernel-firmware",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                (),
            ),
            _Package(
                16,
                "fictional-kernel-compat",
                "asmith",
                (_Track(_SP3_UPDATE, _IBS, (_SERVER_15_SP3,)),),
                (),
            ),
            _Package(
                18,
                "fictional-openssh",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                ("dbrown",),
            ),
            _Package(
                22,
                "fictional-lz4",
                "bwilson",
                (_Track(_GIT_16, _GIT, (_SERVER_16,)),),
                (),
            ),
            _Package(
                26,
                "fictional-glibc",
                "bwilson",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                ("ghill",),
            ),
            _Package(
                26,
                "fictional-libidn",
                "bwilson",
                (_Track(_GIT_16, _GIT, (_SERVER_16, _MICRO_6_2)),),
                (),
            ),
            _Package(
                26,
                "fictional-libunistring",
                "bwilson",
                (_Track(_GIT_16, _GIT, (_SERVER_16,)),),
                (),
            ),
            _Package(
                27,
                "fictional-bind",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                (),
            ),
            _Package(
                30,
                "fictional-libarchive",
                "asmith",
                (_Track(_SP7_UPDATE, _IBS, (_SERVER_15_SP7,)),),
                (),
            ),
        )
    }
)

_MAINTAINED_PACKAGE_NAMES: Final = frozenset(
    {
        *_PACKAGES,
        "fictional-openssl-3",
        "libfictional-openssl",
        "Fictional-ImageTool",
    }
)
"""Maintained Package Names: every package name of Packages, Tracks, and
Maintainers and three names that no Ticket holds."""

_SUSE_ASSESSMENTS: Final[frozendict[str, tuple[str, str]]] = frozendict(
    {
        "CVE-2099-0013": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "asmith"),
        "CVE-2099-0014": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "asmith"),
        "CVE-2099-0015": ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "bwilson"),
        "CVE-2099-0016": ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "asmith"),
        "CVE-2099-0012": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "asmith"),
        "CVE-2099-0024": ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "bwilson"),
        "CVE-2099-0025": ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "asmith"),
    }
)

_AGED_TICKETS: Final = ((7, 5), (12, 20), (13, 25), (26, 35), (27, 12))
"""Aged Tickets: `(SNTL number, age in days)`, in the order of their
operations."""
_AGED_PUBLISHED_DAYS: Final[frozendict[str, int]] = frozendict(
    {
        "CVE-2099-0012": 21,
        "CVE-2099-0013": 26,
        "CVE-2099-0024": 36,
        "CVE-2099-0025": 2,
    }
)
"""Aged Tickets: the published date of the CVE of an aged Ticket, in days
before `T`, where it replaces `T - n`."""
_EXPIRED_EMBARGO: Final = (27, "asmith", 2)
"""Aged Tickets: `(SNTL number, actor, days before T)` of the coordinated
release date that the last operation of the Ticket work sets, after the
aging."""
_SUSE_PROVIDER: Final = "SUSE"

_MANUAL_REFERENCE: Final = ManualReferenceCreateInput(
    url="https://bugzilla.example.com/show_bug.cgi?id=1000012",
    title="Fictional bug report",
    type=ReferenceType.ISSUE,
)
_SCANNER_REFERENCE: Final = ManualReferenceCreateInput(
    url="https://scanner.example.com/findings/CVE-2099-0010",
    title="Fictional scanner finding",
    type=ReferenceType.ISSUE,
)
_EDITED_REFERENCE: Final = ManualReferenceCreateInput(
    url="https://advisories.example.com/fictional-openssl/draft",
    title="Fictional advisory draft",
    type=ReferenceType.ARTICLE,
)
_REFERENCE_EDIT: Final = ManualReferenceUpdateInput(
    url="https://advisories.example.com/fictional-openssl/2099-0012",
    title="Fictional advisory",
    description="Fixed in fictional-openssl 3.0.99.",
    type=ReferenceType.ADVISORY,
)
_DELETED_REFERENCE: Final = ManualReferenceCreateInput(
    url="https://lists.example.com/fictional-openssl/2099-0012",
    title="Fictional mailing list post",
    type=ReferenceType.ARTICLE,
)

# The Product release records of `SNTL-14`, one of each kind of evidence
# (Tickets, `SNTL-14`): an advisory at `T - 2d`, the track release of the
# release request `900003` at its acceptance time `T - 3d` (IBS Requests),
# the Product GA evidence of the same release request, whose build the pool
# of `Server 17.0` ships, and the codestream GA project, both without a
# time.
_RELEASE_ADVISORY: Final = "SUSE-SU-2099:0001-1"
_RELEASED_DAYS_AGO: Final = 2
_TRACK_RELEASE_REQUEST: Final = 900003
_TRACK_RELEASED_DAYS_AGO: Final = 3
_GA_PROJECT: Final = "SUSE:FLES-Micro-6.2:GA"

# The Product release records of the `fictional-libidn` Git track of
# `SNTL-26` (Tickets, `SNTL-26`): the advisory of `Micro 6.2` at
# `T - 22d`, and the shipped build of the same advisory for `Server 16.0`,
# without a time. The `fictional-libunistring` Git track of `SNTL-26`
# records `Server 16.0` with the changelogs of the builds that its Product
# repository ships, without a time.
_GIT_RELEASE_ADVISORY: Final = "SUSE-FLES-Micro-6.2-1"
_GIT_RELEASED_DAYS_AGO: Final = 22
_CHANGELOG_REPOSITORY: Final = _SERVER_16_PRODUCTS

# IBS Requests: number -> (type, incident, upstream created in days before T)
_MI: Final = IBSRequestActionType.MAINTENANCE_INCIDENT
_MR: Final = IBSRequestActionType.MAINTENANCE_RELEASE
_IBS_REQUESTS: Final[frozendict[int, tuple[IBSRequestActionType, int | None, int]]] = (
    frozendict(
        {
            900000: (_MI, None, 20),
            900001: (_MI, None, 5),
            900002: (_MI, 90001, 12),
            900003: (_MR, 90001, 6),
            900004: (_MI, 90002, 9),
            900005: (_MR, 90002, 2),
            900006: (_MI, 90003, 30),
            900007: (_MR, 90003, 20),
            900008: (_MI, 90004, 11),
            900009: (_MR, 90004, 7),
        }
    )
)
_REVIEW, _NEW = IBSRequestState.REVIEW, IBSRequestState.NEW
_ACCEPTED, _DECLINED = IBSRequestState.ACCEPTED, IBSRequestState.DECLINED

_Observed = tuple[int, IBSRequestState, int]
"""`(request number, state, upstream update in days before T)`."""

_OBSERVATIONS: Final[
    frozendict[str, tuple[tuple[DeliveryStatus, tuple[_Observed, ...]], ...]]
] = frozendict(
    {
        "fictional-httpd": (
            (DeliveryStatus.IN_PROGRESS, ((900000, _REVIEW, 19),)),
            (
                DeliveryStatus.IN_PROGRESS,
                ((900000, _DECLINED, 18), (900001, _REVIEW, 4)),
            ),
        ),
        "fictional-libxml": (
            (DeliveryStatus.IN_PROGRESS, ((900002, _REVIEW, 11),)),
            (DeliveryStatus.IN_PROGRESS, ((900002, _ACCEPTED, 10), (900003, _NEW, 6))),
            (DeliveryStatus.RELEASED, ((900003, _ACCEPTED, 3),)),
        ),
        "fictional-openssh": (
            (DeliveryStatus.IN_PROGRESS, ((900004, _REVIEW, 9),)),
            (DeliveryStatus.IN_PROGRESS, ((900004, _ACCEPTED, 8), (900005, _NEW, 2))),
        ),
        "fictional-glibc": (
            (DeliveryStatus.IN_PROGRESS, ((900006, _REVIEW, 29),)),
            (
                DeliveryStatus.IN_PROGRESS,
                ((900006, _ACCEPTED, 27), (900007, _REVIEW, 19)),
            ),
        ),
        "fictional-bind": (
            (DeliveryStatus.IN_PROGRESS, ((900008, _REVIEW, 10),)),
            (
                DeliveryStatus.IN_PROGRESS,
                ((900008, _ACCEPTED, 8), (900009, _REVIEW, 6)),
            ),
        ),
    }
)
"""The complete observations of each package's SP7 track, in order (IBS
Requests)."""

# Git Pull Requests: (repository, number) -> (type, opened in days before T)
_ZLIB_PR: Final = ("fictional-pool/fictional-zlib", 21)
_LIBIDN_PR: Final = ("fictional-pool/fictional-libidn", 22)
_FLFO_CLOSED_PR: Final = ("fictional-products/FLFO", 901)
_FLFO_MERGED_PR: Final = ("fictional-products/FLFO", 902)
_PKG, _CODESTREAM = GitPullRequestType.PACKAGE, GitPullRequestType.CODESTREAM
_GIT_PULL_REQUESTS: Final[
    frozendict[tuple[str, int], tuple[GitPullRequestType, int]]
] = frozendict(
    {
        _ZLIB_PR: (_PKG, 2),
        _LIBIDN_PR: (_PKG, 30),
        _FLFO_CLOSED_PR: (_CODESTREAM, 28),
        _FLFO_MERGED_PR: (_CODESTREAM, 25),
    }
)
_OPEN, _MERGED, _CLOSED = (
    GitPullRequestState.OPEN,
    GitPullRequestState.MERGED,
    GitPullRequestState.CLOSED,
)

_GitObserved = tuple[tuple[str, int], GitPullRequestState, int | None]
"""`(pull request, state, merged or closed in days before T)`."""

_GIT_OBSERVATIONS: Final[
    frozendict[str, tuple[tuple[int, tuple[_GitObserved, ...]], ...]]
] = frozendict(
    {
        "fictional-zlib": ((0, ((_ZLIB_PR, _OPEN, None),)),),
        "fictional-libidn": (
            (0, ((_LIBIDN_PR, _OPEN, None), (_FLFO_CLOSED_PR, _OPEN, None))),
            (
                0,
                (
                    (_LIBIDN_PR, _OPEN, None),
                    (_FLFO_CLOSED_PR, _CLOSED, 25),
                    (_FLFO_MERGED_PR, _OPEN, None),
                ),
            ),
            (
                1,
                (
                    (_LIBIDN_PR, _MERGED, 22),
                    (_FLFO_CLOSED_PR, _CLOSED, 25),
                    (_FLFO_MERGED_PR, _MERGED, 22),
                ),
            ),
        ),
    }
)
"""The complete observations of each package's `SUSE:FLFO:16.0` track, in
order, each as `(fix count, pull requests)` (Git Pull Requests)."""

_IBS_SOURCE_PROJECT: Final = "SUSE:FLES-15-SP7:Branches"
_IBS_ORIGIN: Final = "SUSE_FLES-15-SP7_Update"
_EVIDENCE_STATES: Final = frozenset({_REVIEW, _NEW, _ACCEPTED})
"""Request states whose action the observation holds; a `declined` request
establishes nothing, so Algorithm step 3 holds its request only."""


# ---------------------------------------------------------------------------
# Payloads and observations
# ---------------------------------------------------------------------------


def _git_observation(
    fix_count: int, observed: tuple[_GitObserved, ...], now: datetime
) -> GitTrackObservation:
    """One complete Git observation: every pull request of the track in its
    listed state (Git Pull Requests)."""
    rows = []
    for (repository, number), state, closed_days in observed:
        pull_request_type, opened_days = _GIT_PULL_REQUESTS[(repository, number)]
        rows.append(
            PullRequestRow(
                pull_request_type=pull_request_type,
                repository=repository,
                number=number,
                state=state,
                upstream_created_at=now - timedelta(days=opened_days),
                upstream_closed_at=(
                    None if closed_days is None else now - timedelta(days=closed_days)
                ),
            )
        )
    return GitTrackObservation(fix_count=fix_count, pull_requests=tuple(rows))


def _description(cve_id: str) -> str:
    return f"Fictional vulnerability {cve_id} of the Sentinel example dataset."


def _published(cve_id: str, now: datetime) -> datetime:
    """`T - n` days, or the published date of the CVE of an aged Ticket."""
    days = _AGED_PUBLISHED_DAYS.get(cve_id, int(cve_id.rsplit("-", 1)[1]))
    return now - timedelta(days=days)


def _nvd_payload(cve: _CVE, now: datetime) -> CVEIngestPayload:
    """An NVD ingestion. A field without a value is omitted, not `None`,
    because an explicit `None` clears the stored value."""
    assert cve.nvd_vector is not None
    fields: dict[str, object] = {
        "description": _description(cve.cve_id),
        "cve_state": CveState.PUBLISHED,
        "published_date": _published(cve.cve_id, now),
        "modified_date": now - timedelta(days=1),
        "cvss_assessments": [
            CVSSAssessmentEntry(provider_name="NVD", vector_string=cve.nvd_vector)
        ],
    }
    if cve.cwe is not None:
        fields["cwe_classifications"] = [CWEEntry(cwe_id=cve.cwe, source="NVD")]
    return CVEIngestPayload.model_validate(fields)


def _mitre_payload(cve: _CVE, now: datetime) -> CVEIngestPayload:
    """A MITRE ingestion with the CNA that owns the record and the further
    data of the table."""
    owner = _CNA_OF[cve.cve_id]
    fields: dict[str, object] = {
        "title": f"Fictional flaw {cve.cve_id}",
        "description": _description(cve.cve_id),
        "published_date": _published(cve.cve_id, now),
        "cve_state": CveState.REJECTED if cve.rejected else CveState.PUBLISHED,
        "cna": CNAEntry(
            org_id=owner.org_id,
            short_name=owner.short_name,
            short_name_observed_at=(
                now - timedelta(days=1) if owner.short_name is not None else None
            ),
        ),
    }
    if cve.cve_id == "CVE-2099-0009":
        fields["affected_version_operations"] = [
            _replace("cna", _TAR_CNA_ENTRIES),
            _replace("adp:CISA-ADP", _TAR_ADP_ENTRIES),
        ]
    elif cve.cve_id == _LARGE_SCOPE_CVE:
        fields["affected_version_operations"] = [
            _replace("cna", _large_scope_entries())
        ]
    if cve.cve_id == "CVE-2099-0010":
        fields["ssvc_assessment"] = SSVCEntry(
            exploitation=SSVCExploitation.POC,
            automatable=SSVCAutomatable.NO,
            technical_impact=SSVCTechnicalImpact.PARTIAL,
            version="2.0.3",
            assessed_at=now - timedelta(days=3),
        )
    elif cve.cve_id == "CVE-2099-0013":
        fields["ssvc_assessment"] = SSVCEntry(
            exploitation=SSVCExploitation.ACTIVE,
            automatable=SSVCAutomatable.YES,
            technical_impact=SSVCTechnicalImpact.PARTIAL,
            version="2.0.3",
            assessed_at=now - timedelta(days=4),
        )
    if cve.rejected:
        fields["date_rejected"] = now - timedelta(days=2)
    return CVEIngestPayload.model_validate(fields)


def _replace(
    source_container: str, entries: Sequence[AffectedVersionEntry]
) -> AffectedVersionScopeOperation:
    """The complete observed snapshot of one affected-version scope."""
    return AffectedVersionScopeOperation(
        source_container=source_container,
        operation=AffectedVersionOperation.REPLACE,
        entries=list(entries),
    )


def _large_scope_entries() -> list[AffectedVersionEntry]:
    """The generated `cna` scope of `_LARGE_SCOPE_CVE` (CVEs): one
    `affected` entry of version type `semver` for each version `2.{m}.{p}`,
    `m` from 0 to 4 and `p` from 0 to 99."""
    return [
        AffectedVersionEntry(
            vendor="Example",
            product="fictional-httpd",
            version=f"2.{minor}.{patch}",
            version_type="semver",
            status="affected",
        )
        for minor in range(_LARGE_SCOPE_SIZE // 100)
        for patch in range(100)
    ]


def _ghsa_payload(cve_id: str) -> CVEIngestPayload:
    """A GHSA ingestion: the external identifier and, for `CVE-2099-0009`,
    the `ghsa` scope."""
    fields: dict[str, object] = {
        "external_identifiers": [
            ExternalIdentifierEntry(
                source=CVEExternalIdentifierSource.GHSA, identifier=_GHSA[cve_id]
            )
        ]
    }
    if cve_id == "CVE-2099-0009":
        fields["affected_version_operations"] = [_replace("ghsa", _TAR_GHSA_ENTRIES)]
    return CVEIngestPayload.model_validate(fields)


def _ibs_action(package: str, number: int, *, state: IBSRequestState) -> ActionWrite:
    """The one action of request `number` for `package` in the SP7
    codestream, in the form of its state (IBS Requests)."""
    action_type, incident, _ = _IBS_REQUESTS[number]
    accepted = state is _ACCEPTED
    physical = f"{package}.{_IBS_ORIGIN}"
    if action_type is _MI:
        source_project = _IBS_SOURCE_PROJECT
        target_project = f"SUSE:Maintenance:{incident}" if accepted else None
        target_package = physical if accepted else None
        target_release_project: str | None = _SP7_UPDATE
        incident_number = incident if accepted else None
    else:
        source_project = f"SUSE:Maintenance:{incident}"
        target_project = _SP7_UPDATE
        target_package = f"{package}.{incident}"
        target_release_project = None
        incident_number = incident
    return ActionWrite(
        key=action_key(
            number,
            action_type,
            source_project=source_project,
            source_package=physical,
            target_project=target_project,
            target_package=target_package,
            target_release_project=target_release_project,
        ),
        request_number=number,
        action_type=action_type,
        source_project=source_project,
        source_package=physical,
        target_project=target_project,
        target_package=target_package,
        target_release_project=target_release_project,
        logical_package=package,
        codestream_name=_SP7_UPDATE,
        incident_number=incident_number,
        accepted_revision="1" if accepted else None,
        accepted_srcmd5=f"{number:032d}" if accepted else None,
    )


def _observation(
    package: str,
    derived: DeliveryStatus,
    observed: Sequence[_Observed],
    now: datetime,
) -> Observation:
    requests = tuple(
        RequestWrite(
            request_number=number,
            state=state,
            superseded_by_request_number=None,
            upstream_created_at=now - timedelta(days=_IBS_REQUESTS[number][2]),
            upstream_updated_at=now - timedelta(days=updated),
        )
        for number, state, updated in observed
    )
    actions = tuple(
        _ibs_action(package, number, state=state)
        for number, state, _ in observed
        if state in _EVIDENCE_STATES
    )
    return Observation(derived, requests, actions)


# ---------------------------------------------------------------------------
# The load
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    """Clock seam for the load instant `T` (Time Base)."""
    return datetime.now(UTC)


async def load_example_dataset(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    progress: ExampleDatasetProgress | None = None,
) -> None:
    """Load the example dataset into a newly created database.

    Service-owned orchestration boundary (example-dataset.md, Service:
    `load_example_dataset()`; docs/conventions.md, Caller-Owned Service
    Transactions): opens one session for the guard and one for each
    operation.

    Q1: `session_factory` creates the load's sessions; `progress`, when
    given, receives the start and completion of each step and every
    committed operation.

    Q2: the Empty-Database Guard, before any write: a `User`, `Ticket`,
    `CVE`, or `Product` row raises `ExampleDatasetNotEmptyError`.

    Q3: captures `T` and `D`, applies the guard, imports the production
    fetcher registry, then performs the seven steps of `STEPS` with the
    operations, attribution, and values of Dataset Content, each operation
    committed in its own transaction, under Isolation. A failure stops the
    load at the failing operation, which rolls back; the operations
    committed before it remain.

    Q4: creates no audit event of its own; the delegated services create
    their events.

    Q5: not idempotent; after a load that committed at least one
    operation, a repeated invocation raises `ExampleDatasetNotEmptyError`
    and writes nothing.

    Q6: `ExampleDatasetNotEmptyError` and `ExampleDatasetEffectError`;
    every exception of a delegated service and every database exception
    propagate unchanged.
    """
    load = _Load(session_factory, progress or _NoProgress(), _utc_now())
    await load.guard()
    import app.services.fetcher_discovery  # noqa: F401  (production registry)

    for step, perform in (
        (USERS_STEP, load.users),
        (SETTINGS_STEP, load.system_settings),
        (FETCHERS_STEP, load.fetchers),
        (CATALOG_STEP, load.product_catalog),
        (PACKAGE_NAMES_STEP, load.package_names),
        (TICKETS_STEP, load.cves_and_tickets),
        (WORK_STEP, load.ticket_work),
    ):
        load.progress.step_started(step)
        await perform()
        load.progress.step_completed(step)


class _Load:
    """The state of one load: its time base and the identifiers that its
    operations create."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        progress: ExampleDatasetProgress,
        now: datetime,
    ) -> None:
        self.session_factory = session_factory
        self.progress = progress
        self.now = now
        self.today: date = now.date()
        self.user_ids: dict[str, uuid.UUID] = {}
        self.ticket_ids: dict[int, uuid.UUID] = {}
        self.cve_ids: dict[str, uuid.UUID] = {}

    # -- transactions -------------------------------------------------------

    async def run[R](self, operation: Callable[[AsyncSession], Awaitable[R]]) -> R:
        """Run one operation in its own session and transaction and commit
        it, unless it registered a post-commit effect (Isolation)."""
        async with self.session_factory() as session:
            try:
                result = await operation(session)
                convergence = pending_ticket_convergence_effects(session)
                callbacks = detach_post_commit_callbacks(session)
                if convergence or callbacks:
                    # The rollback below discards the effect unpublished.
                    raise ExampleDatasetEffectError()
                await session.commit()
            except BaseException:
                await session.rollback()
                raise
        self.progress.operation_committed()
        return result

    async def publish(
        self, publication: Callable[[AsyncSession], Awaitable[object]]
    ) -> None:
        """Run one catalog or package name publication, which commits its
        own transaction in a session with no open transaction."""
        async with self.session_factory() as session:
            try:
                await publication(session)
            except BaseException:
                await session.rollback()
                raise
        self.progress.operation_committed()

    async def guard(self) -> None:
        """The Empty-Database Guard."""
        async with self.session_factory() as session:
            occupied = await session.scalar(
                select(
                    or_(
                        *(
                            select(model.id).exists()
                            for model in (User, Ticket, CVE, Product)
                        )
                    )
                )
            )
            await session.rollback()
        if occupied:
            raise ExampleDatasetNotEmptyError()

    async def caller(self, db: AsyncSession, username: str) -> TicketCaller:
        """The consumer caller context of a dataset user: its identity and
        effective scope."""
        user_id = self.user_ids[username]
        roles = await user_service.get_user_roles(db, user_id)
        return TicketCaller.authenticated(user_id, get_effective_scope(roles))

    # -- Users --------------------------------------------------------------

    async def users(self) -> None:
        for user in _USERS:
            # The first administrator is created without an acting user.
            acting = None if user.username == _ADMIN else self.user_ids[_ADMIN]

            async def create(
                db: AsyncSession,
                user: _User = user,
                acting: uuid.UUID | None = acting,
            ) -> uuid.UUID:
                created = await user_service.create_user(
                    db,
                    username=user.username,
                    email=user.email,
                    full_name=user.full_name,
                    password=PASSWORD,
                    roles=[(role, _MANUAL_ORIGIN) for role in user.roles],
                    bot=user.bot,
                    acting_user_id=acting,
                )
                return created.id

            self.user_ids[user.username] = await self.run(create)

    # -- System settings ------------------------------------------------------

    async def system_settings(self) -> None:
        for version in _CVSS_VERSION_CHANGES:

            async def change(
                db: AsyncSession, version: Literal["3.1", "4.0"] = version
            ) -> None:
                await settings_service.update_default_cvss_version(
                    db, new_version=version, acting_user_id=self.user_ids[_ADMIN]
                )

            await self.run(change)

    # -- Fetchers -------------------------------------------------------------

    async def fetchers(self) -> None:
        await self.run(fetcher_bootstrap.bootstrap_fetcher_configs)
        await self.run(self.earlier_runs)
        for name in sorted(FETCHER_REGISTRY):
            # `sync_nvd_cves` stays enabled until its last run (CVEs).
            if name != _NVD_FETCHER:
                await self.disable_fetcher(name)

    async def disable_fetcher(self, name: str) -> None:
        """`update_fetcher_config()` with `enabled = false` by `jdoe`."""

        async def disable(db: AsyncSession) -> None:
            # The returned RedBeat propagation is not applied (Isolation).
            await fetcher_operations.update_fetcher_config(
                db,
                fetcher_name=name,
                user_id=self.user_ids[_ADMIN],
                payload=fetcher_operations.UpdateConfigPayload(enabled=False),
            )

        await self.run(disable)

    async def earlier_runs(self, db: AsyncSession) -> None:
        """The runs before the load, written in one operation (Fetcher Runs
        and CVE Source Records)."""
        for earlier in _EARLIER_RUNS:
            started = self.now - timedelta(hours=earlier.hours)
            failed = earlier.status is FetcherRunStatus.FAILURE
            db.add(
                _scheduled_run(
                    earlier.fetcher,
                    started=started,
                    finished=started + timedelta(seconds=earlier.seconds),
                    status=earlier.status,
                    error_message=_RUN_ERROR_MESSAGE if failed else None,
                    error_detail=_RUN_ERROR_DETAIL if failed else None,
                    error_traceback=_RUN_ERROR_TRACEBACK if failed else None,
                )
            )
        await db.flush()

    async def database_now(self) -> datetime:
        """The database wall clock, read in a session that writes nothing."""
        async with self.session_factory() as session:
            instant: datetime | None = await session.scalar(
                select(func.clock_timestamp())
            )
            await session.rollback()
        assert instant is not None
        return instant

    async def last_nvd_run(self, started: datetime) -> None:
        """The last run of `sync_nvd_cves`: the failure of its failed item,
        then its record, finished at the database time of the write, so that
        the failure lies within the run (Fetcher Runs and CVE Source
        Records)."""

        async def run(db: AsyncSession) -> None:
            await cve_service.record_source_status(
                db, self.cve_ids[_NVD_FAILED_CVE], _NVD, CVESourceFetchStatus.FAILURE
            )
            finished = await db.scalar(select(func.clock_timestamp()))
            assert finished is not None
            db.add(
                _scheduled_run(
                    _NVD_FETCHER,
                    started=started,
                    finished=finished,
                    status=FetcherRunStatus.PARTIAL,
                    items_succeeded=_LAST_RUN_SUCCEEDED,
                    items_created=_LAST_RUN_SUCCEEDED,
                    items_failed=1,
                )
            )
            await db.flush()

        await self.run(run)

        async def missing(db: AsyncSession) -> None:
            # A single-CVE fetch of the NVD source that does not find the CVE.
            await cve_service.record_source_status(
                db, self.cve_ids[_NVD_MISSING_CVE], _NVD, CVESourceFetchStatus.MISSING
            )

        await self.run(missing)

    # -- Product catalog ------------------------------------------------------

    def _day(self, offset: int | None) -> date | None:
        return None if offset is None else self.today + timedelta(days=offset)

    def _lifecycle(self, product: _Product) -> LifecycleDates:
        assert product.lifecycle is not None
        fcs, gs_end, es_end, rs_end = product.lifecycle
        return LifecycleDates(
            first_customer_ship_date=self._day(fcs),
            general_support_end_date=self._day(gs_end),
            extended_support_end_date=self._day(es_end),
            reactive_support_end_date=self._day(rs_end),
        )

    async def product_catalog(self) -> None:
        products = [
            CatalogProduct(
                cpe=product.cpe,
                name=product.name,
                version=product.version,
                display_name=product.display_name,
                repos=product.repositories,
            )
            for product in _PRODUCTS
        ]
        await self.publish(lambda db: publish_snapshot(db, products, self.now))
        lifecycle = {
            product.cpe: self._lifecycle(product)
            for product in _PRODUCTS
            if product.lifecycle is not None
        }
        await self.publish(lambda db: publish_lifecycle_dates(db, lifecycle))
        thresholds = {
            product.cpe: product.cvss_threshold
            for product in _PRODUCTS
            if product.cvss_threshold is not None
        }
        await self.publish(lambda db: publish_thresholds(db, thresholds))

    # -- package names --------------------------------------------------------

    async def package_names(self) -> None:
        """The package name publication of Maintained Package Names, which
        stands for `sync_smelt_packages`."""
        await self.publish(
            lambda db: publish_maintained_packages(db, _MAINTAINED_PACKAGE_NAMES)
        )

    # -- CVEs and tickets -----------------------------------------------------

    async def ingest(
        self, cve_id: str, source: CVESourceType, payload: CVEIngestPayload
    ) -> None:
        """One ingestion: `upsert_cve()` with its automatic references in
        the same transaction, as the fetcher of `source` would."""
        first = cve_id not in self.cve_ids
        references = _AUTOMATIC_REFERENCES.get(cve_id, ()) if first else ()

        async def upsert(db: AsyncSession) -> tuple[uuid.UUID, uuid.UUID]:
            result = await cve_service.upsert_cve(db, cve_id, source, payload)
            if references:
                await reference_service.upsert_references(
                    db,
                    result.ticket.id,
                    cve_id,
                    _NVD_FETCHER,
                    None,
                    [
                        AutomaticReferenceInput(url=url, upstream_tags=[tag])
                        for url, tag in references
                    ],
                )
            return result.cve.id, result.ticket.id

        cve_uuid, ticket_id = await self.run(upsert)
        if first:
            self.cve_ids[cve_id] = cve_uuid
            self.ticket_ids[_ticket_number(cve_id)] = ticket_id

    async def first_ingestion(self, cve_id: str) -> None:
        cve = _CVE_DATA[cve_id]
        assert cve.first is not None
        payload = (
            _nvd_payload(cve, self.now)
            if cve.first is _NVD
            else _mitre_payload(cve, self.now)
        )
        await self.ingest(cve_id, cve.first, payload)

    async def manual_ticket(self, ticket: _ManualTicket) -> None:
        async def create(db: AsyncSession) -> tuple[uuid.UUID, uuid.UUID | None]:
            created = await ticket_service.create_ticket(
                db,
                acting_user_id=self.user_ids[ticket.creator],
                cve_id=ticket.cve_id,
                title=ticket.title,
                description=ticket.description,
                severity_manual=ticket.severity,
                is_confidential=ticket.confidential,
                coordinated_release_at=None
                if ticket.coordinated_release_days is None
                else self.now + timedelta(days=ticket.coordinated_release_days),
                source=ticket_service.TicketCreationSource.MANUAL,
            )
            return created.id, created.cve_id

        ticket_id, cve_uuid = await self.run(create)
        self.ticket_ids[ticket.number] = ticket_id
        if ticket.cve_id is not None and cve_uuid is not None:
            self.cve_ids[ticket.cve_id] = cve_uuid

    async def cves_and_tickets(self) -> None:
        nvd_run_started = await self.database_now()
        for cve_id in _FIRST_BEFORE_MANUAL:
            await self.first_ingestion(cve_id)
        await self.last_nvd_run(nvd_run_started)
        # Before the first manual creation, so that its freshness refresh
        # finds no enabled source (Isolation).
        await self.disable_fetcher(_NVD_FETCHER)
        for ticket in _MANUAL_TICKETS:
            await self.manual_ticket(ticket)
        for cve_id in _FIRST_AFTER_MANUAL:
            await self.first_ingestion(cve_id)
        await self.manual_ticket(_LAST_MANUAL_TICKET)
        for cve_id in _NVD_AFTER_MANUAL:
            await self.ingest(cve_id, _NVD, _nvd_payload(_CVE_DATA[cve_id], self.now))
        for cve_id in _MITRE_FURTHER:
            await self.ingest(
                cve_id, _MITRE, _mitre_payload(_CVE_DATA[cve_id], self.now)
            )
        for cve_id, days in _KEV_ADDED.items():
            await self.ingest(
                cve_id,
                CVESourceType.KEV,
                CVEIngestPayload(
                    kev_data=KEVEntry(date_added=self.today + timedelta(days=days))
                ),
            )
        for cve_id, (score, percentile) in _EPSS.items():
            await self.ingest(
                cve_id,
                CVESourceType.EPSS,
                CVEIngestPayload(
                    epss_score=EPSSEntry(
                        score=float(score),
                        percentile=float(percentile),
                        assessed_at=self.today - timedelta(days=1),
                    )
                ),
            )
        for cve_id in _GHSA:
            await self.ingest(cve_id, CVESourceType.GHSA, _ghsa_payload(cve_id))
        for cve_id in _OSV:
            await self.ingest(
                cve_id,
                CVESourceType.OSV,
                CVEIngestPayload(
                    affected_version_operations=[_replace("osv", _TAR_OSV_ENTRIES)]
                ),
            )
        for cna in _CNAS:
            if cna.metadata is not None:
                await self.cna_metadata(cna.org_id, cna.metadata)
        for org_id, auto_ignore in _AUTO_IGNORE_CHANGES:
            await self.cna_auto_ignore(org_id, auto_ignore)
        await self.first_ingestion(_UNDER_POLICY)
        for ticket in _TRAILING_MANUAL_TICKETS:
            await self.manual_ticket(ticket)
        await self.ingest(
            _REJECTED_LATER,
            _MITRE,
            _mitre_payload(_CVE_DATA[_REJECTED_LATER], self.now),
        )

    async def cna_auto_ignore(self, org_id: uuid.UUID, auto_ignore: bool) -> None:
        """Step 8: one `set_cna_auto_ignore()` by `jdoe` (CNAs)."""

        async def change(db: AsyncSession) -> None:
            await cna_service.set_cna_auto_ignore(
                db,
                org_id=str(org_id),
                auto_ignore=auto_ignore,
                acting_user_id=self.user_ids[_ADMIN],
            )

        await self.run(change)

    async def cna_metadata(self, org_id: uuid.UUID, metadata: _CNAMetadata) -> None:
        """Step 8: one system operation of `update_cna_metadata()`, standing
        for `sync_mitre_cnas` (CNAs)."""

        async def update(db: AsyncSession) -> None:
            cna_id = await db.scalar(select(CNA.id).where(CNA.org_id == org_id))
            assert cna_id is not None, "the MITRE ingestions created the CNA"
            await cna_service.update_cna_metadata(
                db,
                cna_id=cna_id,
                organization_name=metadata.organization_name,
                types=metadata.types,
                scope=metadata.scope,
            )

        await self.run(update)

    # -- Ticket work ----------------------------------------------------------

    async def add_package(self, name: str) -> None:
        package = _PACKAGES[name]

        async def add(db: AsyncSession) -> None:
            tracks = []
            for track in package.tracks:
                product_ids = await _product_ids(db, track.products)
                tracks.append(
                    package_service.ResolvedTrackData(
                        reference=track.reference,
                        workflow_type=track.workflow,
                        catalog_product_ids=product_ids,
                    )
                )
            await package_service.add_package_records(
                db,
                ticket_id=self.ticket_ids[package.ticket],
                package_name=package.name,
                tracks=tracks,
                maintainer_emails={_EMAILS[name] for name in package.maintainers},
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(add)

    async def track_status(
        self,
        name: str,
        reference: str,
        status: PackageStatus,
        actor: str | None,
        *,
        force: bool = False,
    ) -> None:
        """`set_track_status()` by `actor`; `None` stands for track release
        detection, a system operation. `force` is the verified
        `admin_ticket_ops` of the caller."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def set_status(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.set_track_status(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                status=status,
                acting_user_id=None if actor is None else self.user_ids[actor],
                caller=package_service.SYSTEM_INVOCATION
                if actor is None
                else await self.caller(db, actor),
                force=force,
            )

        await self.run(set_status)

    async def exclude_package(self, name: str) -> None:
        """`soft_delete_ticket_package()` of `name` by the user who added
        it."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def exclude(db: AsyncSession) -> None:
            package_id = await db.scalar(
                select(TicketPackage.id).where(
                    TicketPackage.ticket_id == ticket_id,
                    TicketPackage.package_name == name,
                )
            )
            assert package_id is not None
            await package_service.soft_delete_ticket_package(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(exclude)

    async def exclude_track(self, name: str, reference: str) -> None:
        """`soft_delete_ticket_package_track()` of the track `reference` of
        `name` by the user who added the package."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def exclude(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.soft_delete_ticket_package_track(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(exclude)

    async def exclude_product(self, name: str, reference: str, cpe: str) -> None:
        """`soft_delete_ticket_package_product()` of `cpe` under the track
        `reference` of `name` by the user who added the package."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def exclude(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.soft_delete_ticket_package_product(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                ticket_package_product_id=await _occurrence(db, track_id, cpe),
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(exclude)

    async def eligibility_override(
        self, name: str, reference: str, cpe: str, eligible: bool
    ) -> None:
        """`set_product_eligibility()` of `cpe` under the track `reference`
        of `name`, set to `eligible` by the user who added the package."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def override(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.set_product_eligibility(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                ticket_package_product_id=await _occurrence(db, track_id, cpe),
                eligible=eligible,
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(override)

    async def suse_assessment(self, cve_id: str) -> None:
        vector, actor = _SUSE_ASSESSMENTS[cve_id]

        async def assess(db: AsyncSession) -> None:
            await ticket_mutations.upsert_cvss_assessment(
                db,
                cve_id=self.cve_ids[cve_id],
                provider=_SUSE_PROVIDER,
                vector_string=vector,
                caller=ticket_mutations.CVSSMutationCaller.MANUAL_SUSE,
                acting_user_id=self.user_ids[actor],
                ticket_caller=await self.caller(db, actor),
            )

        await self.run(assess)

    async def ibs_observations(self, name: str) -> None:
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]
        for derived, observed in _OBSERVATIONS[name]:
            observation = _observation(name, derived, observed, self.now)

            async def apply(
                db: AsyncSession, observation: Observation = observation
            ) -> None:
                _, track_id = await _track(db, ticket_id, name, _SP7_UPDATE)
                await apply_ibs_request_observation(
                    db, track_id=track_id, observation=observation
                )

            await self.run(apply)

    async def git_observations(self, name: str) -> None:
        """Git track release detection applies the observations of the
        `SUSE:FLFO:16.0` track of `name` in order (Git Pull Requests)."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]
        for fix_count, observed in _GIT_OBSERVATIONS[name]:
            observation = _git_observation(fix_count, observed, self.now)

            async def apply(
                db: AsyncSession, observation: GitTrackObservation = observation
            ) -> None:
                _, track_id = await _track(db, ticket_id, name, _GIT_16)
                await apply_git_track_observation(
                    db, track_id=track_id, observation=observation
                )

            await self.run(apply)

    async def product_release(
        self,
        name: str,
        reference: str,
        cpe: str,
        evidence: ProductReleaseEvidence,
        *,
        advisory: str = _RELEASE_ADVISORY,
        advisory_days_ago: int = _RELEASED_DAYS_AGO,
    ) -> None:
        """Product release detection records the release of `cpe` on the
        track `reference` of `name` with `evidence` and the fictional time
        and context of that evidence (a system operation). `advisory` is
        the advisory identifier of `advisory` and `shipped_build` evidence,
        and `advisory_days_ago` the issued time of `advisory` evidence in
        days before `T`. `shipped_changelog` evidence names the Product
        repository `SUSE:Products:FLES:16.0:x86_64`."""
        ticket_id = self.ticket_ids[_PACKAGES[name].ticket]
        released_at: datetime | None = None
        advisory_id: str | None = None
        release_request_number: int | None = None
        ga_project: str | None = None
        repository: str | None = None
        match evidence:
            case ProductReleaseEvidence.ADVISORY:
                released_at = self.now - timedelta(days=advisory_days_ago)
                advisory_id = advisory
            case ProductReleaseEvidence.SHIPPED_BUILD:
                advisory_id = advisory
            case ProductReleaseEvidence.TRACK_RELEASE:
                released_at = self.now - timedelta(days=_TRACK_RELEASED_DAYS_AGO)
                release_request_number = _TRACK_RELEASE_REQUEST
            case ProductReleaseEvidence.PRODUCT_GA:
                release_request_number = _TRACK_RELEASE_REQUEST
            case ProductReleaseEvidence.CODESTREAM_GA:
                ga_project = _GA_PROJECT
            case ProductReleaseEvidence.SHIPPED_CHANGELOG:
                repository = _CHANGELOG_REPOSITORY

        async def release(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.record_product_release(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                ticket_package_product_id=await _occurrence(db, track_id, cpe),
                evidence=evidence,
                released_at=released_at,
                advisory_id=advisory_id,
                release_request_number=release_request_number,
                ga_project=ga_project,
                repository=repository,
            )

        await self.run(release)

    async def restore_package(self, name: str) -> None:
        """`restore_ticket_package()` of `name` by the user who added it."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def restore(db: AsyncSession) -> None:
            package_id = await db.scalar(
                select(TicketPackage.id).where(
                    TicketPackage.ticket_id == ticket_id,
                    TicketPackage.package_name == name,
                )
            )
            assert package_id is not None
            await package_service.restore_ticket_package(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(restore)

    async def restore_track(self, name: str, reference: str) -> None:
        """`restore_ticket_package_track()` of the track `reference` of
        `name` by the user who added the package."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def restore(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.restore_ticket_package_track(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(restore)

    async def restore_product(self, name: str, reference: str, cpe: str) -> None:
        """`restore_ticket_package_product()` of `cpe` under the track
        `reference` of `name` by the user who added the package."""
        package = _PACKAGES[name]
        ticket_id = self.ticket_ids[package.ticket]

        async def restore(db: AsyncSession) -> None:
            package_id, track_id = await _track(db, ticket_id, name, reference)
            await package_service.restore_ticket_package_product(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track_id,
                ticket_package_product_id=await _occurrence(db, track_id, cpe),
                acting_user_id=self.user_ids[package.actor],
                caller=await self.caller(db, package.actor),
            )

        await self.run(restore)

    async def manual_reference(
        self, number: int, reference: ManualReferenceCreateInput, actor: str
    ) -> uuid.UUID:
        """`create_reference()` of `reference` on `SNTL-{number}` by
        `actor`; returns the reference identifier."""
        ticket_id = self.ticket_ids[number]

        async def create(db: AsyncSession) -> uuid.UUID:
            created = await reference_service.create_reference(
                db,
                await _locator(db, ticket_id),
                await self.caller(db, actor),
                reference,
            )
            return created.id

        return await self.run(create)

    async def edit_reference(
        self,
        number: int,
        reference_id: uuid.UUID,
        edit: ManualReferenceUpdateInput,
        actor: str,
    ) -> None:
        """`update_reference()` of a manual reference of `SNTL-{number}` by
        `actor`."""
        ticket_id = self.ticket_ids[number]

        async def update(db: AsyncSession) -> None:
            await reference_service.update_reference(
                db,
                await _locator(db, ticket_id),
                reference_id,
                await self.caller(db, actor),
                edit,
            )

        await self.run(update)

    async def delete_reference(
        self, number: int, reference_id: uuid.UUID, actor: str
    ) -> None:
        """`delete_reference()` of a manual reference of `SNTL-{number}` by
        `actor`."""
        ticket_id = self.ticket_ids[number]

        async def delete(db: AsyncSession) -> None:
            await reference_service.delete_reference(
                db,
                await _locator(db, ticket_id),
                reference_id,
                await self.caller(db, actor),
            )

        await self.run(delete)

    async def access(
        self, number: int, target: str, actor: str, *, granted: bool
    ) -> None:
        """`grant_access()` or `revoke_access()` of `target` on
        `SNTL-{number}` by `actor`."""
        ticket_id = self.ticket_ids[number]

        async def change(db: AsyncSession) -> None:
            caller = await self.caller(db, actor)
            if granted:
                await ticket_service.grant_access(
                    db,
                    ticket_id=ticket_id,
                    target_user=target,
                    acting_user_id=self.user_ids[actor],
                    caller=caller,
                )
            else:
                await ticket_service.revoke_access(
                    db,
                    ticket_id=ticket_id,
                    target_user=target,
                    acting_user_id=self.user_ids[actor],
                    caller=caller,
                )

        await self.run(change)

    async def duplicate(self, number: int, of: int, actor: str) -> None:
        """`mark_as_duplicate()` of `SNTL-{number}` as a duplicate of
        `SNTL-{of}` by `actor`."""
        ticket_id, target_id = self.ticket_ids[number], self.ticket_ids[of]

        async def mark(db: AsyncSession) -> None:
            await ticket_service.mark_as_duplicate(
                db,
                ticket_id=ticket_id,
                duplicate_of_id=target_id,
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
            )

        await self.run(mark)

    async def confidentiality(
        self, number: int, is_confidential: bool, actor: str
    ) -> None:
        """`set_confidentiality()` of `SNTL-{number}` by `actor`."""
        ticket_id = self.ticket_ids[number]

        async def change(db: AsyncSession) -> None:
            await ticket_service.set_confidentiality(
                db,
                ticket_id=ticket_id,
                is_confidential=is_confidential,
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
            )

        await self.run(change)

    async def ticket_text(
        self,
        number: int,
        actor: str,
        *,
        title: str | MISSING | None = MISSING,
        description: str | MISSING | None = MISSING,
    ) -> None:
        """`update_ticket()` of the text of `SNTL-{number}` by `actor`; an
        omitted field keeps its value."""
        ticket_id = self.ticket_ids[number]

        async def change(db: AsyncSession) -> None:
            await ticket_service.update_ticket(
                db,
                ticket_id=ticket_id,
                title=title,
                description=description,
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
            )

        await self.run(change)

    async def priority_override(
        self, number: int, priority: TicketPriority, actor: str
    ) -> None:
        """`set_priority_override()` of `priority` on `SNTL-{number}` by
        `actor`."""
        ticket_id = self.ticket_ids[number]

        async def prioritize(db: AsyncSession) -> None:
            await ticket_service.set_priority_override(
                db,
                ticket_id=ticket_id,
                priority=priority,
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
            )

        await self.run(prioritize)

    async def ignore(self, number: int, reason: TicketIgnoreReason, actor: str) -> None:
        """`ignore_ticket()` of `SNTL-{number}` with `reason` by `actor`."""
        ticket_id = self.ticket_ids[number]

        async def mark_ignored(db: AsyncSession) -> None:
            await ticket_service.ignore_ticket(
                db,
                ticket_id=ticket_id,
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
                reason=reason,
            )

        await self.run(mark_ignored)

    async def age(self, number: int, days: int) -> None:
        """Set the creation time of `SNTL-{number}` to `T - days` under its
        lock; no other value but `updated_at` changes and no event is
        created (Aged Tickets)."""
        ticket_id = self.ticket_ids[number]

        async def backdate(db: AsyncSession) -> None:
            ticket = await db.get(Ticket, ticket_id, with_for_update=True)
            assert ticket is not None
            ticket.created_at = self.now - timedelta(days=days)
            await db.flush()

        await self.run(backdate)

    async def ticket_work(self) -> None:
        affected, fixed = PackageStatus.AFFECTED, PackageStatus.FIXED
        # SNTL-9
        sntl_9 = self.ticket_ids[9]

        async def take(db: AsyncSession) -> None:
            await ticket_service.assign_ticket(
                db,
                ticket_id=sntl_9,
                assignee=_INACTIVE,
                acting_user_id=self.user_ids[_INACTIVE],
                caller=await self.caller(db, _INACTIVE),
            )

        await self.run(take)
        # SNTL-10
        await self.manual_reference(10, _SCANNER_REFERENCE, _BOT)
        # SNTL-11
        await self.add_package("fictional-curl")
        await self.track_status("fictional-curl", _GIT_16, affected, "bwilson")
        for name in _SNTL_11_MORE_PACKAGES:
            await self.add_package(name)
        # SNTL-12
        sntl_12 = self.ticket_ids[12]

        async def assign(db: AsyncSession) -> None:
            await ticket_service.assign_ticket(
                db,
                ticket_id=sntl_12,
                assignee="asmith",
                acting_user_id=self.user_ids["bwilson"],
                caller=await self.caller(db, "bwilson"),
            )

        await self.run(assign)
        await self.priority_override(12, TicketPriority.P1, "bwilson")
        await self.manual_reference(12, _MANUAL_REFERENCE, "asmith")
        edited = await self.manual_reference(12, _EDITED_REFERENCE, "asmith")
        await self.edit_reference(12, edited, _REFERENCE_EDIT, "asmith")
        deleted = await self.manual_reference(12, _DELETED_REFERENCE, "asmith")
        await self.delete_reference(12, deleted, "asmith")
        await self.add_package("fictional-openssl")
        await self.track_status("fictional-openssl", _SP7_UPDATE, affected, "asmith")
        await self.add_package("fictional-zlib")
        await self.track_status("fictional-zlib", _GIT_16, affected, "asmith")
        await self.suse_assessment("CVE-2099-0012")
        await self.git_observations("fictional-zlib")
        # SNTL-13
        await self.add_package("fictional-httpd")
        await self.track_status("fictional-httpd", _SP7_UPDATE, affected, "asmith")
        await self.suse_assessment("CVE-2099-0013")
        await self.priority_override(13, TicketPriority.P3, "asmith")
        await self.ibs_observations("fictional-httpd")
        # SNTL-14
        await self.add_package("fictional-libxml")
        await self.track_status("fictional-libxml", _SP7_UPDATE, affected, "asmith")
        await self.suse_assessment("CVE-2099-0014")
        await self.ibs_observations("fictional-libxml")
        await self.track_status("fictional-libxml", _SP7_UPDATE, fixed, None)
        await self.track_status("fictional-libxml", _MICRO_6_2_UPDATE, fixed, None)
        await self.product_release(
            "fictional-libxml",
            _SP7_UPDATE,
            _SERVER_15_SP7,
            ProductReleaseEvidence.ADVISORY,
        )
        await self.product_release(
            "fictional-libxml",
            _SP7_UPDATE,
            _LTSS_15_SP5,
            ProductReleaseEvidence.TRACK_RELEASE,
        )
        await self.product_release(
            "fictional-libxml",
            _SP7_UPDATE,
            _SERVER_17,
            ProductReleaseEvidence.PRODUCT_GA,
        )
        await self.product_release(
            "fictional-libxml",
            _MICRO_6_2_UPDATE,
            _MICRO_6_2,
            ProductReleaseEvidence.CODESTREAM_GA,
        )
        # SNTL-15: the SUSE assessment, below the threshold of `Server LTSS
        # 15 SP5`, makes that Product not eligible without an override and
        # resolves the Ticket.
        await self.add_package("fictional-sudo")
        await self.track_status(
            "fictional-sudo", _GIT_16, PackageStatus.NOT_AFFECTED, "bwilson"
        )
        await self.track_status(
            "fictional-sudo", _SP4_UPDATE, PackageStatus.WONT_FIX, "bwilson"
        )
        await self.track_status("fictional-sudo", _SP5_UPDATE, affected, "bwilson")
        await self.suse_assessment("CVE-2099-0015")
        # SNTL-16: the exclusions and restorations precede the SUSE
        # assessment, while the Ticket is in Analysis, and the restorations
        # touch only records that are not actionable; the override follows
        # the assessment with the value that the threshold gives, so that no
        # operation regresses the Resolved Ticket (Isolation).
        await self.add_package("fictional-kernel")
        await self.track_status("fictional-kernel", _SP5_UPDATE, affected, "asmith")
        await self.exclude_track("fictional-kernel", _SP4_UPDATE)
        await self.exclude_product("fictional-kernel", _SP5_UPDATE, _SERVER_15_SP7)
        await self.add_package("fictional-kernel-firmware")
        await self.exclude_package("fictional-kernel-firmware")
        await self.add_package("fictional-kernel-compat")
        await self.exclude_package("fictional-kernel-compat")
        await self.restore_package("fictional-kernel-compat")
        await self.exclude_track("fictional-kernel", _SP3_UPDATE)
        await self.restore_track("fictional-kernel", _SP3_UPDATE)
        await self.exclude_product("fictional-kernel", _SP3_UPDATE, _SERVER_15_SP3)
        await self.restore_product("fictional-kernel", _SP3_UPDATE, _SERVER_15_SP3)
        await self.suse_assessment("CVE-2099-0016")
        await self.eligibility_override(
            "fictional-kernel", _SP5_UPDATE, _LTSS_15_SP5, eligible=False
        )
        # SNTL-17: `eblack` ignores the Ticket and is then deactivated, which
        # unassigns `SNTL-9` and keeps `eblack` the assignee of the Ignored
        # `SNTL-17`.
        await self.ignore(17, TicketIgnoreReason.NOT_SHIPPED, _INACTIVE)

        async def deactivate(db: AsyncSession) -> None:
            await user_service.deactivate_user(
                db,
                self.user_ids[_INACTIVE],
                acting_user_id=self.user_ids[_ADMIN],
                reason=_DEACTIVATION_REASON,
            )

        await self.run(deactivate)
        # SNTL-18
        await self.add_package("fictional-openssh")
        await self.track_status("fictional-openssh", _SP7_UPDATE, affected, "asmith")
        await self.ibs_observations("fictional-openssh")
        await self.access(18, "cwhite", "asmith", granted=True)
        await self.access(18, _BOT, "asmith", granted=True)
        await self.access(18, _BOT, "asmith", granted=False)
        # SNTL-19
        await self.confidentiality(19, True, "bwilson")
        # SNTL-21
        await self.ticket_text(21, "bwilson", title=_SNTL_21_TITLE)
        # SNTL-22: marking it as a duplicate repoints its duplicate SNTL-32;
        # the description is then set on the `Duplicated` Ticket.
        await self.add_package("fictional-lz4")
        await self.duplicate(32, 22, "bwilson")
        await self.duplicate(22, 21, "bwilson")
        await self.ticket_text(22, "bwilson", description=_SNTL_22_DESCRIPTION)
        # SNTL-25
        await self.ignore(25, TicketIgnoreReason.OTHER, "asmith")
        # SNTL-26
        await self.add_package("fictional-glibc")
        await self.track_status("fictional-glibc", _SP7_UPDATE, affected, "bwilson")
        # Before the SUSE assessment, while the Ticket is in Analysis, so that
        # its ANALYSIS track does not move the Ticket back from Analyzed.
        await self.add_package("fictional-libidn")
        await self.add_package("fictional-libunistring")
        await self.track_status("fictional-libidn", _GIT_16, fixed, _ADMIN, force=True)
        await self.track_status(
            "fictional-libunistring", _GIT_16, fixed, _ADMIN, force=True
        )
        await self.suse_assessment("CVE-2099-0024")
        await self.ibs_observations("fictional-glibc")
        await self.git_observations("fictional-libidn")
        await self.product_release(
            "fictional-libidn",
            _GIT_16,
            _MICRO_6_2,
            ProductReleaseEvidence.ADVISORY,
            advisory=_GIT_RELEASE_ADVISORY,
            advisory_days_ago=_GIT_RELEASED_DAYS_AGO,
        )
        await self.product_release(
            "fictional-libidn",
            _GIT_16,
            _SERVER_16,
            ProductReleaseEvidence.SHIPPED_BUILD,
            advisory=_GIT_RELEASE_ADVISORY,
        )
        await self.product_release(
            "fictional-libunistring",
            _GIT_16,
            _SERVER_16,
            ProductReleaseEvidence.SHIPPED_CHANGELOG,
        )
        # SNTL-27
        await self.add_package("fictional-bind")
        await self.track_status("fictional-bind", _SP7_UPDATE, affected, "asmith")
        await self.suse_assessment("CVE-2099-0025")
        await self.ibs_observations("fictional-bind")
        # SNTL-29: the embargo ends before its coordinated release date.
        await self.confidentiality(29, False, "asmith")
        # SNTL-30
        await self.add_package("fictional-libarchive")
        await self.track_status("fictional-libarchive", _SP7_UPDATE, affected, "asmith")
        # Aged Tickets, after the Ticket work.
        for number, days in _AGED_TICKETS:
            await self.age(number, days)
        # Then the expired embargo, which must not precede the aged
        # creation time (tickets.md, Coordinated Release Date).
        number, actor, days_ago = _EXPIRED_EMBARGO
        expired = self.ticket_ids[number]

        async def expire(db: AsyncSession) -> None:
            await ticket_service.set_coordinated_release_date(
                db,
                ticket_id=expired,
                coordinated_release_at=self.now - timedelta(days=days_ago),
                acting_user_id=self.user_ids[actor],
                caller=await self.caller(db, actor),
            )

        await self.run(expire)


# ---------------------------------------------------------------------------
# Run records
# ---------------------------------------------------------------------------


def _scheduled_run(
    fetcher: str,
    *,
    started: datetime,
    finished: datetime,
    status: FetcherRunStatus,
    items_succeeded: int = 0,
    items_created: int = 0,
    items_failed: int = 0,
    error_message: str | None = None,
    error_detail: str | None = None,
    error_traceback: str | None = None,
) -> FetcherRun:
    """A finalized scheduled run record: created and adopted at `started`,
    with no user and no cursor (Fetcher Runs and CVE Source Records)."""
    return FetcherRun(
        fetcher_name=fetcher,
        created_at=started,
        started_at=started,
        finished_at=finished,
        duration_seconds=(finished - started).total_seconds(),
        status=status.value,
        items_succeeded=items_succeeded,
        items_created=items_created,
        items_updated=0,
        items_failed=items_failed,
        error_message=error_message,
        error_detail=error_detail,
        error_traceback=error_traceback,
        triggered_by=FetcherRunTriggeredBy.SCHEDULE.value,
        hard_time_limit_seconds=_HARD_TIME_LIMIT_SECONDS,
    )


# ---------------------------------------------------------------------------
# Identifier reads
# ---------------------------------------------------------------------------


async def _product_ids(db: AsyncSession, cpes: Sequence[str]) -> tuple[uuid.UUID, ...]:
    """The Product IDs of `cpes`, in their order."""
    rows = await db.execute(
        select(Product.cpe, Product.id).where(Product.cpe.in_(list(cpes)))
    )
    ids = {row.cpe: row.id for row in rows}
    return tuple(ids[cpe] for cpe in cpes)


async def _locator(db: AsyncSession, ticket_id: uuid.UUID) -> str:
    """The public `SNTL-{n}` locator of `ticket_id`."""
    sequence_id = await db.scalar(
        select(Ticket.sequence_id).where(Ticket.id == ticket_id)
    )
    assert sequence_id is not None
    return format_ticket_id(sequence_id)


async def _occurrence(db: AsyncSession, track_id: uuid.UUID, cpe: str) -> uuid.UUID:
    """The ID of the occurrence of the Product `cpe` under `track_id`."""
    [product_id] = await _product_ids(db, (cpe,))
    occurrence_id = await db.scalar(
        select(TicketPackageProduct.id).where(
            TicketPackageProduct.ticket_package_track_id == track_id,
            TicketPackageProduct.product_id == product_id,
        )
    )
    assert occurrence_id is not None
    return occurrence_id


async def _track(
    db: AsyncSession, ticket_id: uuid.UUID, package_name: str, reference: str
) -> tuple[uuid.UUID, uuid.UUID]:
    """`(package ID, track ID)` of the track `reference` of `package_name`
    below `ticket_id`."""
    row = (
        await db.execute(
            select(TicketPackage.id, TicketPackageTrack.id)
            .join(
                TicketPackageTrack,
                TicketPackageTrack.ticket_package_id == TicketPackage.id,
            )
            .where(
                TicketPackage.ticket_id == ticket_id,
                TicketPackage.package_name == package_name,
                TicketPackageTrack.reference == reference,
            )
        )
    ).one()
    return row[0], row[1]
