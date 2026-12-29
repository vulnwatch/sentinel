"""Structural tests for the Git track release detection lock, I/O, and
codestream boundaries.

- `_apply_locally()` in `app/services/packages/git_track_release.py` is
  the only function of the detector that takes the Ticket row lock, and
  `apply_git_track_observation()` the only other function that takes it.
  `_apply_locally()` is called only by `_Run._apply()`, and
  `_write_observation()`, which performs their writes under that lock, only
  by the two of them. All three
  perform no HTTP, Redis, or Celery I/O, make no `SuseGitClient` or
  `_Reads` call, and never commit, roll back, or close the session they
  are given
  (docs/features/packages/git-track-release-detection.md, Shared
  Reconciliation, Algorithm: no network request, Redis command, or task
  publication while a Ticket lock is held; Local Outcome;
  docs/features/packages/package-service.md, Module invariant:
  I/O-then-Lock pattern).
- The example dataset loader is the only module that references
  `apply_git_track_observation()` (Trusted Observation Application: its
  only caller). A self-test proves that every reference form is found.
- No other function of `git_track_release.py` and no function of the
  fetcher module `detect_git_track_releases.py` takes a lock, and the
  selection and snapshot reads never write or end their transaction
  (Algorithm step 1: one read-only transaction).
- The fetcher module only reads through the session it is given: the
  session reaches nothing but `select_git_track_ids()`, and its one session
  operation is the commit that ends that read
  (docs/features/platform/fetcher-infrastructure.md, Interface contract:
  no direct Ticket lock, the passed session is for read-only queries
  only). It opens no session of its own.
- Neither module imports `app.celery_app`, a Redis client, or
  `task_publication` (Local Outcome: there is no post-commit effect).
- No codestream is named in the code (Scope: "No codestream is named in
  code or configuration"): no string literal of the detector, its SUSE Git
  client, its SMELT codestream lookup, or its package sources contains a
  codestream name or branch. Docstrings are exempt, as in the literal
  `FOR UPDATE` check of `test_ibs_track_release_boundaries.py`: they are
  documentation, and they may name an example. A self-test proves that the
  check detects a violating literal.

The behavior is proven by
`tests/test_services/test_packages/test_git_track_release*.py` and
`test_detect_git_track_releases.py`; these checks keep a later edit from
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
_BOUNDARY = _PACKAGES / "git_track_release.py"
_FETCHER = _PACKAGES / "detect_git_track_releases.py"
_PACKAGE = "app.services.packages"

_LOCKING: Final = "_apply_locally"
_TRUSTED: Final = "apply_git_track_observation"
_TRUSTED_CALLER: Final = "services/example_dataset.py"
_WRITER: Final = "_write_observation"
_APPLY: Final = "_Run._apply"
_SELECTION: Final = "select_git_track_ids"
_SNAPSHOT: Final = "load_git_track_snapshots"
_FETCHER_CLASS: Final = "DetectGitTrackReleases"

_LOCK_OWNERS: Final[dict[Path, list[str]]] = {
    _BOUNDARY: [_LOCKING, _TRUSTED],
    _FETCHER: [],
}
"""Every detector module and the qualified functions allowed to take a
row lock in it (the fetcher module joins with none)."""

_FOR_UPDATE: Final = re.compile(r"\bfor\s+(no\s+key\s+)?update\b", re.IGNORECASE)

_IO_NAMES: Final = {
    "httpx",
    "http_client",
    "_http",
    "SuseGitClient",
    "_git",
    "git",
    "_Reads",
    "reads",
    "_observe",
    "_attempt",
    "RequestSpacer",
    "fetch_codestream_location",
    "read_changelog",
    "task_publication",
    "publish_task",
    "drain_ticket_convergence",
    "redis",
    "celery",
    "celery_app",
    "async_session_factory",
    "session_factory",
}
"""Names through which a function could perform HTTP, `src.suse.de`,
SMELT, broker, or Redis I/O, or open another session."""

_SESSION_WRITES: Final = {
    "add",
    "add_all",
    "flush",
    "delete",
    "merge",
    "rollback",
    "commit",
    "close",
    "with_for_update",
}

_FORBIDDEN_IMPORTS: Final = (
    "app.celery_app",
    "app.services.task_publication",
    "redis",
    "celery",
)
"""Module prefixes that neither detector module may import, except
`celery.exceptions`, which holds only the exception types that the modules
let propagate (`SoftTimeLimitExceeded`)."""

_ALLOWED_IMPORT: Final = "celery.exceptions"

_CODESTREAM_MODULES: Final = (
    _BOUNDARY,
    _FETCHER,
    _PACKAGES / "suse_git_client.py",
    _PACKAGES / "smelt_codestream_location.py",
    _PACKAGES / "git_package_sources.py",
)
"""The detector and every module that reads its sources."""

_CODESTREAM_NAMES: Final = re.compile(
    r"SUSE:SLFO|SUSE:ALP|SLFO:|SLFO_Kernel|SUSE_ALP|slfo-|products/|pool/",
    re.IGNORECASE,
)
"""Fragments of a codestream name (`SUSE:SLFO:1.2`,
`SUSE:ALP:Source:Standard:Core:1.0`), a branch (`slfo-1.2`), or a
codestream or package repository (`products/SLFO`, `pool/curl`). The
SMELT codestream type `SLFO` alone is not a codestream name."""


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }


def _qualified_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str | None:
    """`Class.method` or `function` of the innermost enclosing function."""
    names: list[str] = []
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if names:
                # A nested function is attributed to its outer function.
                names = []
            names.append(node.name)
        elif isinstance(node, ast.ClassDef) and names:
            names.insert(0, node.name)
    return ".".join(names) if names else None


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """Module-level functions by name and class methods as `Class.method`."""
    found: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            found[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    found[f"{node.name}.{item.name}"] = item
    return found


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


def _session_calls(node: ast.AST, receiver: str) -> set[str]:
    """The methods called directly on the name `receiver`."""
    return {
        child.func.attr
        for child in ast.walk(node)
        if isinstance(child, ast.Call)
        and isinstance(child.func, ast.Attribute)
        and isinstance(child.func.value, ast.Name)
        and child.func.value.id == receiver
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


def _string_literals(tree: ast.AST) -> list[tuple[int, str]]:
    """Every non-docstring `str` or `bytes` literal, including the parts of
    an f-string, with its line."""
    docstrings = _docstrings(tree)
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or node in docstrings:
            continue
        if isinstance(node.value, str):
            found.append((node.lineno, node.value))
        elif isinstance(node.value, bytes):
            found.append((node.lineno, node.value.decode("utf-8", "replace")))
    return found


def _codestream_literals(tree: ast.AST) -> list[int]:
    """The lines of the non-docstring literals that name a codestream."""
    return sorted(
        line
        for line, value in _string_literals(tree)
        if _CODESTREAM_NAMES.search(value)
    )


def _lock_sites(path: Path) -> list[str | None]:
    """The qualified enclosing function of every `with_for_update`
    reference."""
    tree = _tree(path)
    parents = _parents(tree)
    return [
        _qualified_function(node, parents)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "with_for_update"
    ]


def _imports(path: Path) -> set[str]:
    """`imported_modules()` plus `module.name` for every `from module
    import name`, so that a submodule imported by name is found too."""
    modules = imported_modules(path, _PACKAGE)
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return modules


def _forbidden(modules: set[str]) -> set[str]:
    """The modules of `_FORBIDDEN_IMPORTS`, without `_ALLOWED_IMPORT`."""

    def under(module: str, prefix: str) -> bool:
        return module == prefix or module.startswith(f"{prefix}.")

    return {
        module
        for module in modules
        if any(under(module, prefix) for prefix in _FORBIDDEN_IMPORTS)
        and not under(module, _ALLOWED_IMPORT)
    }


_MODULES = [pytest.param(path, id=path.name) for path in _LOCK_OWNERS]


@pytest.mark.unit
class TestTicketLockPlacement:
    @pytest.mark.parametrize("path", _MODULES)
    def test_only_the_designated_functions_take_a_row_lock(self, path: Path) -> None:
        assert _lock_sites(path) == _LOCK_OWNERS[path]

    @pytest.mark.parametrize("path", _MODULES)
    def test_no_literal_for_update_sql(self, path: Path) -> None:
        assert [
            line
            for line, value in _string_literals(_tree(path))
            if _FOR_UPDATE.search(value)
        ] == []

    def test_every_other_function_of_the_boundary_takes_no_lock(self) -> None:
        functions = _functions(_tree(_BOUNDARY))

        assert {_LOCKING, _TRUSTED, _WRITER, _APPLY, _SELECTION, _SNAPSHOT} <= set(
            functions
        )
        assert [
            name
            for name, body in functions.items()
            if name not in {_LOCKING, _TRUSTED}
            and "with_for_update" in _referenced_names(body)
        ] == []

    def test_locking_function_is_called_only_by_apply(self) -> None:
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
                            _qualified_function(node, parents),
                        )
                    )

        assert sites == [("services/packages/git_track_release.py", _APPLY)]

    def test_shared_writer_is_called_only_by_the_lock_owners(self) -> None:
        """`_write_observation()` writes under the Ticket lock that its caller
        holds (Data Model: each row is written only under the lock of its own
        Ticket), so only the two lock owners call it."""
        callers = sorted(
            str(_qualified_function(node, parents))
            for path in sorted(APP_ROOT.rglob("*.py"))
            for tree in [_tree(path)]
            for parents in [_parents(tree)]
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == _WRITER)
                or (isinstance(node.func, ast.Attribute) and node.func.attr == _WRITER)
            )
        )
        referenced_in = {
            str(path.relative_to(APP_ROOT))
            for path in sorted(APP_ROOT.rglob("*.py"))
            if _WRITER in _referenced_names(_tree(path))
        }

        assert callers == sorted([_LOCKING, _TRUSTED])
        assert referenced_in == {"services/packages/git_track_release.py"}


@pytest.mark.unit
class TestLockingFunctionBody:
    @pytest.mark.parametrize("name", [_LOCKING, _TRUSTED, _WRITER])
    def test_performs_no_http_git_broker_or_redis_io(self, name: str) -> None:
        body = _functions(_tree(_BOUNDARY))[name]

        assert _referenced_names(body) & _IO_NAMES == set()

    @pytest.mark.parametrize("name", [_LOCKING, _TRUSTED, _WRITER])
    def test_never_commits_rolls_back_or_closes_the_session(self, name: str) -> None:
        body = _functions(_tree(_BOUNDARY))[name]

        assert _called_attributes(body) & {"commit", "rollback", "close"} == set()

    @pytest.mark.parametrize("name", [_SELECTION, _SNAPSHOT])
    def test_selection_and_snapshot_never_write_or_end_the_transaction(
        self, name: str
    ) -> None:
        body = _functions(_tree(_BOUNDARY))[name]

        assert _session_calls(body, "db") & _SESSION_WRITES == set()


def _references(tree: ast.AST, name: str) -> bool:
    """Whether `tree` references `name` through a name, an attribute, or an
    import alias."""
    return any(
        (isinstance(node, ast.Name) and node.id == name)
        or (isinstance(node, ast.Attribute) and node.attr == name)
        or (isinstance(node, ast.alias) and node.name == name)
        for node in ast.walk(tree)
    )


@pytest.mark.unit
class TestTrustedObservationApplication:
    def test_only_the_example_dataset_loader_references_it(self) -> None:
        """The defining module only defines it, so it is not among the
        referencing modules."""
        modules = {
            str(path.relative_to(APP_ROOT))
            for path in sorted(APP_ROOT.rglob("*.py"))
            if _references(_tree(path), _TRUSTED)
        }

        assert modules == {_TRUSTED_CALLER}

    @pytest.mark.parametrize(
        ("source", "expected"),
        [
            (f"from x import {_TRUSTED} as renamed\n", True),
            (f"import x\nx.{_TRUSTED}()\n", True),
            (f"{_TRUSTED}()\n", True),
            ("from x import apply_git_track\n", False),
        ],
        ids=["import-alias", "attribute", "name", "other-name"],
    )
    def test_reference_detection_finds_every_form(
        self, source: str, expected: bool
    ) -> None:
        assert _references(ast.parse(source), _TRUSTED) is expected


@pytest.mark.unit
class TestFetcherReadsOnly:
    @pytest.mark.parametrize("method", ["execute", "catch_up"])
    def test_the_passed_session_only_reaches_the_selection_and_its_commit(
        self, method: str
    ) -> None:
        """Every method called on the passed `session` is `commit()`, and
        every other use of `session` is an argument of
        `select_git_track_ids()`."""
        body = _functions(_tree(_FETCHER))[f"{_FETCHER_CLASS}.{method}"]
        parents = _parents(body)
        uses: list[str] = []
        for node in ast.walk(body):
            if not (isinstance(node, ast.Name) and node.id == "session"):
                continue
            parent = parents[node]
            if isinstance(parent, ast.Attribute):
                uses.append(f".{parent.attr}")
            elif (
                isinstance(parent, ast.Call)
                and isinstance(parent.func, ast.Name)
                and node in parent.args
            ):
                uses.append(parent.func.id)
            else:
                uses.append(type(parent).__name__)

        assert _session_calls(body, "session") == {"commit"}
        assert sorted(set(uses)) == [".commit", _SELECTION]

    def test_module_calls_no_other_session_operation(self) -> None:
        assert _called_attributes(_tree(_FETCHER)) & _SESSION_WRITES == {"commit"}

    def test_module_opens_no_session(self) -> None:
        tree = _tree(_FETCHER)
        constructed = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }

        assert (
            _referenced_names(tree)
            & {"async_session_factory", "get_async_session", "async_sessionmaker"}
            == set()
        )
        assert "AsyncSession" not in constructed

    def test_imports_no_sqlalchemy_write_construct_or_model(self) -> None:
        modules = _imports(_FETCHER)

        assert {
            name
            for name in modules
            if name.startswith("sqlalchemy.")
            and name.rsplit(".", 1)[-1] in {"update", "insert", "delete", "text"}
        } == set()
        assert [
            module
            for module in modules
            if module == "app.models" or module.startswith("app.models.")
        ] == []


@pytest.mark.unit
class TestNoPublicationOrRedis:
    @pytest.mark.parametrize("path", _MODULES)
    def test_imports_no_celery_app_redis_client_or_task_publication(
        self, path: Path
    ) -> None:
        assert _forbidden(_imports(path)) == set()

    def test_import_check_detects_a_submodule_imported_by_name(
        self, tmp_path: Path
    ) -> None:
        violating = tmp_path / "violating.py"
        violating.write_text(
            "from app.services import task_publication\n"
            "import redis.asyncio\n"
            "from celery import Celery\n"
            "from celery.exceptions import SoftTimeLimitExceeded\n"
            "def f():\n"
            "    from app import celery_app\n",
            encoding="utf-8",
        )

        assert _forbidden(_imports(violating)) == {
            "app.services.task_publication",
            "redis.asyncio",
            "celery",
            "celery.Celery",
            "app.celery_app",
        }


@pytest.mark.unit
class TestNoCodestreamNamed:
    @pytest.mark.parametrize(
        "path", [pytest.param(path, id=path.name) for path in _CODESTREAM_MODULES]
    )
    def test_no_literal_names_a_codestream(self, path: Path) -> None:
        assert _codestream_literals(_tree(path)) == []

    def test_check_detects_a_violating_literal(self) -> None:
        source = (
            '"""Module docstring naming SUSE:SLFO:1.2 is exempt."""\n'
            'TYPE = "SLFO"\n'
            'A = "SUSE:SLFO:1.2"\n'
            'B = f"{x}slfo-1.2"\n'
            'C = b"products/SLFO"\n'
            "def f():\n"
            '    """A docstring naming pool/curl is exempt."""\n'
            '    return "pool/curl"\n'
            'D = "SUSE:SLFO:Kernel:1.0"\n'
            'E = "SUSE:ALP:Source:Standard:Core:1.0"\n'
            'F = "SLFO_Kernel"\n'
            'G = "SUSE_ALP"\n'
            'H = "fictional/repository"\n'
        )

        assert _codestream_literals(ast.parse(source)) == [3, 4, 5, 8, 9, 10, 11, 12]
