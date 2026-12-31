"""Structural tests for the Git Product release detection lock, I/O, and
source boundaries.

- `_record_occurrence_release()` in
  `app/services/packages/git_product_release.py` is the only function of
  the detector that takes the Ticket row lock; it is referenced only within
  `reconcile_git_product_releases()` (directly or through a function nested
  in it) across `backend/app`, performs no repository, broker, or Redis
  I/O, and never commits, rolls back, or closes its caller-owned unit
  (docs/features/packages/git-product-release-detection.md, Local Mutation
  and Concurrency: no external I/O while a Ticket lock is held; one
  independent caller-owned transaction per occurrence that established
  evidence).
- The candidate selection never writes or ends its transaction, and the
  fetcher module takes no lock and only reads through the session it is
  given: its one session operation is the commit that ends the read
  (Fetcher: `detect_git_product_releases`, Algorithm step 1 and Catch-Up;
  docs/features/platform/fetcher-infrastructure.md, Interface contract: the
  passed session is for read-only queries only).
- The repository examinations (`git_product_repositories.py`), the
  evidence decisions (`git_product_release_evidence.py`), and the package
  header validation (`rpm_header.py`) touch no database: all their work
  precedes each Ticket lock (Local Mutation and Concurrency). The header
  validation performs no I/O at all
  (docs/features/integrations/product-repository-downloads.md, Package
  Header).
- No Git detector module imports the IBS API client, the `src.suse.de`
  client, or a SMELT module: the detector reads only the published Product
  repositories (Purpose).

The behavior is proven by
`tests/test_services/test_packages/test_git_product_release.py` and
`test_detect_git_product_releases.py`; these checks keep a later edit from
crossing the boundaries.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Final

import pytest

from tests.support.module_imports import APP_ROOT, imported_modules

_PACKAGES = APP_ROOT / "services" / "packages"
_BOUNDARY = _PACKAGES / "git_product_release.py"
_FETCHER = _PACKAGES / "detect_git_product_releases.py"
_REPOSITORIES = _PACKAGES / "git_product_repositories.py"
_EVIDENCE = _PACKAGES / "git_product_release_evidence.py"
_RPM_HEADER = _PACKAGES / "rpm_header.py"

_DETECTOR_MODULES: Final = (_BOUNDARY, _FETCHER, _REPOSITORIES, _EVIDENCE, _RPM_HEADER)
_PURE_MODULES: Final = (_REPOSITORIES, _EVIDENCE, _RPM_HEADER)

_LOCKING: Final = "_record_occurrence_release"
_ORCHESTRATION: Final = "reconcile_git_product_releases"
_SELECTION: Final = "load_git_product_release_candidates"

_FOR_UPDATE: Final = re.compile(r"\bfor\s+(no\s+key\s+)?update\b", re.IGNORECASE)

_IO_NAMES: Final = {
    "httpx",
    "GitProductExaminations",
    "RepositoryHTTP",
    "RequestSpacer",
    "evaluate_advisory",
    "evaluate_shipped_build",
    "evaluate_shipped_changelog",
    "package_header",
    "fetch_package_header",
    "examinations",
    "task_publication",
    "publish_task",
    "drain_ticket_convergence",
    "redis",
    "celery",
    "celery_app",
    "http_client",
}
"""Names through which a function could perform repository, broker, or
Redis I/O."""

_SESSION_WRITES: Final = {
    "add",
    "add_all",
    "flush",
    "delete",
    "merge",
    "execute",
    "rollback",
    "with_for_update",
}

_FOREIGN_SOURCES: Final = (
    "app.services.ibs_client",
    "app.services.packages.suse_git_client",
)
"""The IBS API and `src.suse.de` clients; SMELT modules are matched by
their `smelt_` prefix."""


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }


def _enclosing_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str | None:
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            return node.name
    return None


def _outermost_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str | None:
    """The module-level function that contains `node`, through any nested
    function."""
    outermost = None
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            outermost = node.name
    return outermost


def _functions(tree: ast.AST) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }


def _referenced_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
        elif isinstance(child, ast.Attribute):
            names.add(child.attr)
        elif isinstance(child, ast.alias):
            names.add(child.asname or child.name.split(".")[-1])
    return names


def _called_attributes(node: ast.AST) -> set[str]:
    return {
        child.func.attr
        for child in ast.walk(node)
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
    }


def _docstrings(tree: ast.AST) -> set[ast.AST]:
    found: set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
        ):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                found.add(body[0].value)
    return found


def _lock_sites(path: Path) -> list[str | None]:
    """The enclosing function of every `with_for_update` reference."""
    tree = _tree(path)
    parents = _parents(tree)
    return [
        _enclosing_function(node, parents)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "with_for_update"
    ]


def _imports(path: Path) -> set[str]:
    return imported_modules(path, "app.services.packages")


@pytest.mark.unit
class TestTicketLockPlacement:
    def test_only_the_locking_function_takes_a_row_lock(self) -> None:
        assert _lock_sites(_BOUNDARY) == [_LOCKING]

    @pytest.mark.parametrize("path", [_FETCHER, *_PURE_MODULES], ids=lambda p: p.name)
    def test_other_detector_modules_take_no_row_lock(self, path: Path) -> None:
        assert _lock_sites(path) == []

    @pytest.mark.parametrize("path", _DETECTOR_MODULES, ids=lambda p: p.name)
    def test_no_literal_for_update_sql(self, path: Path) -> None:
        tree = _tree(path)
        docstrings = _docstrings(tree)

        assert [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node not in docstrings
            and _FOR_UPDATE.search(node.value)
        ] == []

    @pytest.mark.parametrize(
        ("path", "function"),
        [
            pytest.param(_BOUNDARY, _ORCHESTRATION, id="orchestration"),
            pytest.param(_BOUNDARY, _SELECTION, id="selection"),
            pytest.param(_FETCHER, "execute", id="execute"),
            pytest.param(_FETCHER, "catch_up", id="catch-up"),
        ],
    )
    def test_selection_orchestration_and_fetcher_take_no_lock(
        self, path: Path, function: str
    ) -> None:
        assert "with_for_update" not in _referenced_names(
            _functions(_tree(path))[function]
        )

    def test_locking_function_is_referenced_only_by_the_orchestration(self) -> None:
        sites: list[tuple[str, str | None]] = []
        for path in sorted(APP_ROOT.rglob("*.py")):
            tree = _tree(path)
            parents = _parents(tree)
            for node in ast.walk(tree):
                name = (
                    node.id
                    if isinstance(node, ast.Name)
                    else node.attr
                    if isinstance(node, ast.Attribute)
                    else node.name
                    if isinstance(node, ast.alias)
                    else None
                )
                if name == _LOCKING:
                    sites.append(
                        (
                            str(path.relative_to(APP_ROOT)),
                            _outermost_function(node, parents),
                        )
                    )

        assert sites == [("services/packages/git_product_release.py", _ORCHESTRATION)]


@pytest.mark.unit
class TestLockingFunctionBody:
    def test_performs_no_repository_broker_or_redis_io(self) -> None:
        body = _functions(_tree(_BOUNDARY))[_LOCKING]

        assert _referenced_names(body) & _IO_NAMES == set()

    def test_never_commits_rolls_back_or_closes_the_caller_owned_unit(self) -> None:
        body = _functions(_tree(_BOUNDARY))[_LOCKING]

        assert _called_attributes(body) & {"commit", "rollback", "close"} == set()

    def test_selection_never_writes_or_ends_the_transaction(self) -> None:
        body = _functions(_tree(_BOUNDARY))[_SELECTION]

        assert _called_attributes(body) & (_SESSION_WRITES - {"execute"}) == set()
        assert "commit" not in _called_attributes(body)
        assert _referenced_names(body) & _IO_NAMES == set()


@pytest.mark.unit
class TestFetcherReadsOnly:
    def test_imports_no_sqlalchemy_write_construct_or_model(self) -> None:
        tree = _tree(_FETCHER)
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and (node.module or "").startswith("sqlalchemy")
            for alias in node.names
        }

        assert imported & {"update", "insert", "delete", "text"} == set()
        assert [
            module
            for module in _imports(_FETCHER)
            if module == "app.models" or module.startswith("app.models.")
        ] == []

    @pytest.mark.parametrize("function", ["execute", "catch_up"])
    def test_the_passed_session_only_ends_its_read(self, function: str) -> None:
        """Every method called on the passed `session` is `commit()`."""
        body = _functions(_tree(_FETCHER))[function]
        called = {
            node.func.attr
            for node in ast.walk(body)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "session"
        }

        assert called == {"commit"}

    def test_module_calls_no_session_write(self) -> None:
        assert _called_attributes(_tree(_FETCHER)) & _SESSION_WRITES == set()

    def test_module_opens_no_session_of_its_own(self) -> None:
        names = _referenced_names(_tree(_FETCHER))

        assert names & {"async_session_factory", "get_async_session"} == set()
        assert names & _IO_NAMES - {"httpx", "http_client"} == set()


@pytest.mark.unit
class TestDatabaseFreeModules:
    @pytest.mark.parametrize("path", _PURE_MODULES, ids=lambda p: p.name)
    def test_imports_no_database_access(self, path: Path) -> None:
        assert [
            module
            for module in _imports(path)
            if module.split(".")[0] == "sqlalchemy"
            or module in {"app.database", "app.models"}
            or module.startswith(("app.models.", "app.database."))
        ] == []

    @pytest.mark.parametrize("path", _PURE_MODULES, ids=lambda p: p.name)
    def test_references_no_session_or_lock(self, path: Path) -> None:
        assert (
            _referenced_names(_tree(path))
            & {"async_session_factory", "AsyncSession", "with_for_update"}
            == set()
        )


@pytest.mark.unit
class TestPackageHeaderValidation:
    """`rpm_header.py` validates bytes that the repository HTTP layer
    already received: it performs no I/O and depends only on the standard
    library and the shared repository failure type."""

    def test_imports_only_the_standard_library_and_the_failure_type(self) -> None:
        assert {
            module
            for module in _imports(_RPM_HEADER)
            if module.split(".")[0] in {"app", "httpx", "sqlalchemy", "redis"}
        } == {"app.services.packages.ibs_repodata"}

    def test_references_no_io(self) -> None:
        assert _referenced_names(_tree(_RPM_HEADER)) & _IO_NAMES == set()


@pytest.mark.unit
class TestRepositoriesOnly:
    @pytest.mark.parametrize("path", _DETECTOR_MODULES, ids=lambda p: p.name)
    def test_imports_no_ibs_api_src_or_smelt_client(self, path: Path) -> None:
        assert [
            module
            for module in _imports(path)
            if module in _FOREIGN_SOURCES
            or module.startswith(tuple(f"{source}." for source in _FOREIGN_SOURCES))
            or any(part.startswith("smelt") for part in module.split("."))
        ] == []

    @pytest.mark.parametrize("path", _DETECTOR_MODULES, ids=lambda p: p.name)
    def test_references_no_ibs_api_src_or_smelt_client(self, path: Path) -> None:
        names = _referenced_names(_tree(path))

        assert names & {"IBSClient", "ibs_client", "suse_git_client"} == set()
        assert [
            name
            for name in names
            if name.startswith("SuseGit") or name.lower().startswith("smelt")
        ] == []
