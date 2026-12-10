"""Policy-free async helper for git operations on bare clones.

Implements docs/features/platform/git-fetcher-infrastructure.md (Bare Clone
Pattern, Runtime Dependencies, Error Classification, Implementation
Location, Design Principles, Responsibility Separation, Function Catalog).

This is the only module in `app/` that starts a process. Every git command
is passed to `asyncio.create_subprocess_exec` as an argument list, addresses
its repository with `--git-dir` (no repository discovery), places
`--end-of-options` before its positional arguments (Module Invariants,
Rule 2), and runs with the filtered environment of Rule 3. Clone and fetch
fix the threads of the `git index-pack` they start with `-c pack.threads`,
which otherwise follow the CPUs the host reports. The module is
bare-only and otherwise applies no domain defaults; it has no database
access, performs no business logic, and logs no repository content.

Failures are classified by phase. Clone and fetch failures raise
`GitFetchError` without retry. Local reads are retried with a 2/4/8 second
backoff before `GitCorruptionError`. A `git show` failure raises
`GitFileError` without retry. A maintenance failure raises
`GitMaintenanceError` without retry. Exceptions carry git's stderr for
diagnostics only; sanitizing it for public messages is the caller's
responsibility.

The git process started by a call never outlives it: on timeout,
cancellation, or any other exception while it starts or runs, its process
group is terminated (SIGTERM, then SIGKILL after a short grace period) and
the process is reaped before the exception propagates. The fetch disables
git's automatic maintenance, which would otherwise continue detached after
the call, and first removes the pack temporaries that interrupted git
processes left behind; the clone is maintained explicitly by `maintain()`
(Maintenance Operations). A start that asyncio itself abandons after spawning git is an
accepted residual risk (Runtime Dependencies, Process lifecycle).
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
import signal
import stat
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, NamedTuple

import structlog

logger = structlog.get_logger(__name__)

CLONE_TIMEOUT_SECONDS: Final[float] = 50 * 60
FETCH_TIMEOUT_SECONDS: Final[float] = 5 * 60
READ_TIMEOUT_SECONDS: Final[float] = 30
SHOW_TIMEOUT_SECONDS: Final[float] = 30
MAINTENANCE_TIMEOUT_SECONDS: Final[float] = 20 * 60
READ_RETRY_DELAYS_SECONDS: Final[tuple[float, ...]] = (2, 4, 8)

READ_BLOBS_MAX_OBJECTS: Final[int] = 1000
"""The most object IDs that one `read_blobs()` call accepts: the bound keeps
the output and the duration of one call within the Read timeout."""

# The threads of the `git index-pack` that a clone or a fetch starts
# (Clone Operations, Threads): fixed, whatever CPUs the host reports. Git
# passes the `-c` option on to that child process.
_INDEX_PACK_THREADS: Final[int] = 4
_INDEX_PACK_THREADS_OPTION: Final[tuple[str, str]] = (
    "-c",
    f"pack.threads={_INDEX_PACK_THREADS}",
)

# The maintenance repack (Maintenance Operations): a geometric progression
# with factor 2, one delta-search thread whatever CPUs the host reports.
_GEOMETRIC_FACTOR: Final[int] = 2
_MAINTENANCE_THREADS: Final[int] = 1

# Name prefixes of the temporary files that git writes in `objects/pack/`
# (`pack-objects`, `index-pack`: `tmp_pack_*`, `tmp_idx_*`, ...; `repack`:
# `.tmp-<pid>-pack-*`) and leaves behind when it is killed.
_PACK_TEMPORARY_PREFIXES: Final[tuple[str, ...]] = ("tmp_", ".tmp-")

# Seconds a terminated git process group gets to exit after SIGTERM (so git
# can remove its lock files and partial clone) before it receives SIGKILL.
_TERMINATION_GRACE_SECONDS: Final[float] = 5

# Upper bound of the stderr text carried by an exception.
_STDERR_LIMIT: Final[int] = 4096

_SHA_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}")
_SHA_BYTES_PATTERN: Final[re.Pattern[bytes]] = re.compile(rb"[0-9a-f]{40}")
_TREE_MODE_PATTERN: Final[re.Pattern[bytes]] = re.compile(rb"[0-7]{6}")
_EPOCH_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9]+")
_BRANCH_PREFIX: Final[str] = "refs/heads/"
_MISSING_PATH_MARKERS: Final[tuple[str, ...]] = ("does not exist in", "path not found")

# The repository-local variables printed by `git rev-parse --local-env-vars`.
# An inherited value would redirect or reconfigure the target repository.
_GIT_LOCAL_ENV_VARS: Final[frozenset[str]] = frozenset(
    {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_DIR",
        "GIT_GRAFT_FILE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
)

_GIT_ENV_OVERRIDES: Final[frozendict[str, str]] = frozendict(
    {
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "TZ": "UTC",
    }
)


class GitError(Exception):
    """Base class of every git operation failure."""


class GitFetchError(GitError):
    """A clone or fetch failed; an existing clone is intact."""


class GitCorruptionError(GitError):
    """A local read failed persistently; the clone must be re-created."""


class GitFileError(GitError):
    """Reading one file's content failed; other files are unaffected."""


class GitMaintenanceError(GitError):
    """The maintenance of a clone failed; the clone is intact.

    `reason` is `"timeout"` when the maintenance timeout expired and
    `"failed"` for any other failure; it carries no text derived from git's
    output, so it may be logged."""

    def __init__(self, detail: str, *, reason: str) -> None:
        super().__init__(detail)
        self.reason = reason


class TreeEntry(NamedTuple):
    """One file of a tree listed by `list_tree()`."""

    path: str
    """Path from the repository root, decoded with the filesystem
    encoding."""
    object_id: str
    """40-character lowercase hexadecimal ID of the file's blob."""


@dataclass(frozen=True, slots=True)
class _Completed:
    returncode: int
    stdout: bytes
    stderr: str


class _AttemptFailedError(Exception):
    """One failed attempt of an operation; `detail` describes it."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


# Indirection so tests can replace the backoff wait without real delays.
_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep


def _git_subprocess_env() -> dict[str, str]:
    """Process environment without git's repository-local variables, plus
    the git-specific overrides (Module Invariants, Rule 3)."""
    inherited = {
        name: value
        for name, value in os.environ.items()
        if name not in _GIT_LOCAL_ENV_VARS
    }
    return inherited | _GIT_ENV_OVERRIDES


def _git_dir(repo_path: Path) -> str:
    return f"--git-dir={repo_path}"


def _subcommand(args: tuple[str, ...]) -> str:
    """The git subcommand of `args`, after `--git-dir=` and `-c` options."""
    rest = list(args)
    while rest and (rest[0] == "-c" or rest[0].startswith("--git-dir=")):
        del rest[: 2 if rest[0] == "-c" else 1]
    return rest[0] if rest else ""


def _describe(args: tuple[str, ...], completed: _Completed) -> str:
    command = _subcommand(args)
    stderr = completed.stderr.strip()
    return f"git {command} exited with {completed.returncode}: {stderr}"


def _signal_group(pid: int, signum: signal.Signals) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(pid, signum)


def _held(held: BaseException | None, new: BaseException) -> BaseException:
    """The interruption to raise after reaping: the first that is not a
    cancellation, else the latest cancellation."""
    if held is None or isinstance(held, asyncio.CancelledError):
        return new
    return held


async def _terminate(
    process: asyncio.subprocess.Process, original: BaseException
) -> None:
    """Terminate the git process group and reap the git process.

    `original` is the exception that interrupted git. A further interruption
    (cancellation, whole-run signal) while this runs is held until the
    process is reaped. Of `original` and the further interruptions, the
    first that is not a cancellation propagates, else the latest
    cancellation; the module's own timeout never outranks a further
    interruption. This raises only when the result is not `original`."""
    if process.returncode is not None:
        return
    _signal_group(process.pid, signal.SIGTERM)
    interruption: BaseException | None = (
        None if isinstance(original, TimeoutError) else original
    )
    try:
        async with asyncio.timeout(_TERMINATION_GRACE_SECONDS):
            await asyncio.shield(process.wait())
    except TimeoutError:
        pass
    except BaseException as exc:
        interruption = _held(interruption, exc)
    # Also removes helpers (remote transport, index-pack) that outlive the
    # git process itself.
    _signal_group(process.pid, signal.SIGKILL)
    while True:
        try:
            await asyncio.shield(process.wait())
            break
        except BaseException as exc:
            interruption = _held(interruption, exc)
    if interruption is not None and interruption is not original:
        raise interruption


async def _start(
    args: tuple[str, ...], *, with_stdin: bool = False
) -> asyncio.subprocess.Process:
    """Start one git process; a spawn failure is a failed attempt.

    The standard input is a pipe when `with_stdin`, else `/dev/null`.

    asyncio spawns git and then connects its pipes; an interruption there
    would make asyncio kill git alone, not its process group. The start
    therefore runs in its own task, and an interruption meanwhile is held
    until the start completes; the started process is then terminated like
    a running one before the interruption propagates."""
    starting = asyncio.ensure_future(
        asyncio.create_subprocess_exec(
            "git",
            *args,
            stdin=(
                asyncio.subprocess.PIPE if with_stdin else asyncio.subprocess.DEVNULL
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_git_subprocess_env(),
            start_new_session=True,
        )
    )
    interruption: BaseException | None = None
    while not starting.done():
        try:
            await asyncio.wait({starting})
        except BaseException as exc:
            interruption = _held(interruption, exc)
    if interruption is None:
        try:
            return starting.result()
        except OSError as exc:
            raise _AttemptFailedError(f"git could not be started: {exc}") from exc
    if not starting.cancelled() and starting.exception() is None:
        await _terminate(starting.result(), interruption)
    raise interruption


async def _run(
    args: tuple[str, ...], *, limit_seconds: float, stdin: bytes | None = None
) -> _Completed:
    """Run one git command, writing `stdin` to its standard input when it is
    not `None`; a spawn failure or the timeout is a failed attempt. Every
    other exception propagates after the process is gone."""
    process = await _start(args, with_stdin=stdin is not None)
    try:
        async with asyncio.timeout(limit_seconds):
            stdout, stderr = await process.communicate(stdin)
    except BaseException as exc:
        await _terminate(process, exc)
        if isinstance(exc, TimeoutError):
            raise _AttemptFailedError(
                f"git timed out after {limit_seconds:g} seconds"
            ) from exc
        raise
    return _Completed(
        returncode=await process.wait(),
        stdout=stdout,
        stderr=stderr[:_STDERR_LIMIT].decode("utf-8", errors="replace"),
    )


async def _read_with_retries[T](attempt: Callable[[], Awaitable[T]]) -> T:
    """Apply the read retry policy: 4 attempts with 2/4/8 second backoff,
    then `GitCorruptionError`. `attempt` raises `_AttemptFailedError`."""
    for delay in READ_RETRY_DELAYS_SECONDS:
        try:
            return await attempt()
        except _AttemptFailedError:
            await _sleep(delay)
    try:
        return await attempt()
    except _AttemptFailedError as failure:
        raise GitCorruptionError(failure.detail) from None


async def _read(repo_path: Path, *args: str) -> _Completed:
    return await _run((_git_dir(repo_path), *args), limit_seconds=READ_TIMEOUT_SECONDS)


# --- Clone operations -------------------------------------------------------


async def clone(
    url: str,
    dest: Path,
    *,
    filter_spec: str | None = None,
    single_branch: bool = False,
) -> None:
    """Create a bare clone of `url` at `dest`, indexing the received pack
    with a fixed number of threads. Raises `GitFetchError`."""
    args = [*_INDEX_PACK_THREADS_OPTION, "clone", "--bare"]
    if filter_spec is not None:
        args.append(f"--filter={filter_spec}")
    if single_branch:
        args.append("--single-branch")
    args += ["--", url, str(dest)]
    command = tuple(args)
    try:
        completed = await _run(command, limit_seconds=CLONE_TIMEOUT_SECONDS)
    except _AttemptFailedError as failure:
        raise GitFetchError(failure.detail) from None
    if completed.returncode != 0:
        raise GitFetchError(_describe(command, completed))


# --- Fetch operations -------------------------------------------------------


def _remove_pack_temporaries(repo_path: Path) -> None:
    """Remove the temporary files that an interrupted git process left in
    `objects/pack/`. No-op when the directory does not exist."""
    try:
        with os.scandir(repo_path / "objects" / "pack") as iterator:
            entries = list(iterator)
    except FileNotFoundError:
        return
    for entry in entries:
        if entry.name.startswith(_PACK_TEMPORARY_PREFIXES) and not entry.is_dir(
            follow_symlinks=False
        ):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(entry.path)


async def _branch_ref(repo_path: Path) -> str:
    """The clone's own branch (`refs/heads/...`) that `HEAD` names."""

    async def attempt() -> str:
        args = ("symbolic-ref", "--end-of-options", "HEAD")
        completed = await _read(repo_path, *args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        ref = completed.stdout.decode("utf-8", errors="replace").strip()
        if not ref.startswith(_BRANCH_PREFIX) or len(ref.split()) != 1:
            raise _AttemptFailedError("git symbolic-ref HEAD named no local branch")
        return ref

    return await _read_with_retries(attempt)


async def fetch_origin(repo_path: Path) -> None:
    """Remove the pack temporaries of interrupted git processes, then update
    the clone's own branch, and therefore `HEAD`, from the remote's `HEAD`,
    indexing a received pack with a fixed number of threads. Raises
    `GitCorruptionError` (branch lookup) or `GitFetchError`."""
    ref = await _branch_ref(repo_path)
    try:
        await asyncio.to_thread(_remove_pack_temporaries, repo_path)
    except OSError as exc:
        raise GitFetchError(f"pack temporaries could not be removed: {exc}") from exc
    command = (
        _git_dir(repo_path),
        *_INDEX_PACK_THREADS_OPTION,
        "fetch",
        "--no-auto-maintenance",
        "--end-of-options",
        "origin",
        f"+HEAD:{ref}",
    )
    try:
        completed = await _run(command, limit_seconds=FETCH_TIMEOUT_SECONDS)
    except _AttemptFailedError as failure:
        raise GitFetchError(failure.detail) from None
    if completed.returncode != 0:
        raise GitFetchError(_describe(command, completed))


# --- Read operations --------------------------------------------------------


async def get_head_sha(repo_path: Path) -> str:
    """The commit SHA that `HEAD` points to. Raises `GitCorruptionError`."""

    async def attempt() -> str:
        args = ("rev-parse", "--verify", "--end-of-options", "HEAD")
        completed = await _read(repo_path, *args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        sha = completed.stdout.decode("ascii", errors="replace").strip()
        if _SHA_PATTERN.fullmatch(sha) is None:
            raise _AttemptFailedError("git rev-parse HEAD printed no 40-hex SHA")
        return sha

    return await _read_with_retries(attempt)


async def get_commit_date(repo_path: Path, ref: str) -> str:
    """The committer date of `ref` as an ISO 8601 UTC string with `+00:00`.
    Raises `GitCorruptionError`."""

    async def attempt() -> str:
        args = ("log", "-1", "--format=%ct", "--end-of-options", ref)
        completed = await _read(repo_path, *args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        epoch = completed.stdout.decode("ascii", errors="replace").strip()
        if _EPOCH_PATTERN.fullmatch(epoch) is None:
            raise _AttemptFailedError("git log printed no committer epoch")
        return datetime.fromtimestamp(int(epoch), UTC).isoformat()

    return await _read_with_retries(attempt)


def _is_absent_or_not_directory(path: Path) -> bool:
    """Whether `path` definitively is no directory. Any other failure to
    inspect it (for example a transient I/O error) is left to the retried
    git check."""
    try:
        return not stat.S_ISDIR(path.stat().st_mode)
    except FileNotFoundError, NotADirectoryError, ValueError:
        return True
    except OSError:
        return False


async def is_clone_valid(repo_path: Path) -> bool:
    """Whether `repo_path` is a bare repository whose `HEAD` names a commit.
    Never raises for a git or filesystem failure."""
    if await asyncio.to_thread(_is_absent_or_not_directory, repo_path):
        return False

    async def attempt() -> None:
        bare_args = ("rev-parse", "--is-bare-repository")
        completed = await _read(repo_path, *bare_args)
        if completed.returncode != 0 or completed.stdout.strip() != b"true":
            raise _AttemptFailedError(_describe(bare_args, completed))
        head_args = (
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            "HEAD^{commit}",
        )
        completed = await _read(repo_path, *head_args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(head_args, completed))

    try:
        await _read_with_retries(attempt)
    except GitCorruptionError:
        return False
    return True


async def check_sha_reachable(repo_path: Path, sha: str) -> bool:
    """Whether `sha` names a commit in the local object store. A malformed
    SHA is unreachable without invoking git (Module Invariants, Rule 1).
    Raises `GitCorruptionError` only for unexpected failures."""
    if _SHA_PATTERN.fullmatch(sha) is None:
        logger.warning("git_invalid_sha_format")
        return False

    async def attempt() -> bool:
        args = (
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            f"{sha}^{{commit}}",
        )
        completed = await _read(repo_path, *args)
        if completed.returncode == 0:
            return True
        if completed.returncode == 1:
            return False
        raise _AttemptFailedError(_describe(args, completed))

    return await _read_with_retries(attempt)


async def diff_names(
    repo_path: Path,
    from_sha: str,
    to_sha: str,
    *,
    path_filter: str | None = None,
) -> list[str]:
    """Paths added or modified between two commits, renames as delete plus
    add. Raises `GitCorruptionError`, or `ValueError` for an empty
    `path_filter` without invoking git."""
    if path_filter == "":
        raise ValueError("path_filter must not be empty")
    args = [
        "diff",
        "--name-only",
        "-z",
        "--no-renames",
        "--diff-filter=AM",
        "--end-of-options",
        f"{from_sha}..{to_sha}",
    ]
    if path_filter is not None:
        args += ["--", path_filter]
    command = tuple(args)

    async def attempt() -> list[str]:
        completed = await _read(repo_path, *command)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(command, completed))
        return [os.fsdecode(path) for path in completed.stdout.split(b"\0") if path]

    return await _read_with_retries(attempt)


async def rev_list_before(repo_path: Path, before_date: str) -> str | None:
    """The most recent commit on `HEAD` before `before_date`, or `None` when
    no commit precedes it. Raises `GitCorruptionError`."""

    async def attempt() -> str | None:
        args = ("rev-list", "-1", f"--before={before_date}", "--end-of-options", "HEAD")
        completed = await _read(repo_path, *args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        sha = completed.stdout.decode("ascii", errors="replace").strip()
        if not sha:
            return None
        if _SHA_PATTERN.fullmatch(sha) is None:
            raise _AttemptFailedError("git rev-list printed no 40-hex SHA")
        return sha

    return await _read_with_retries(attempt)


async def list_tree(repo_path: Path, ref: str) -> list[TreeEntry]:
    """Every file of the tree of `ref`, recursively, in git's order; an entry
    that is not a blob is omitted. Raises `GitCorruptionError`."""
    args = ("ls-tree", "-r", "-z", "--end-of-options", ref)

    async def attempt() -> list[TreeEntry]:
        completed = await _read(repo_path, *args)
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        return _parse_tree(completed.stdout)

    return await _read_with_retries(attempt)


def _parse_tree(output: bytes) -> list[TreeEntry]:
    """The blob entries of `git ls-tree -z` output; any other form is a
    failed attempt."""
    if output and not output.endswith(b"\0"):
        raise _AttemptFailedError("git ls-tree printed an unterminated entry")
    entries: list[TreeEntry] = []
    for record in output.split(b"\0")[:-1]:
        metadata, tab, path = record.partition(b"\t")
        fields = metadata.split(b" ")
        if (
            not tab
            or not path
            or len(fields) != 3
            or _TREE_MODE_PATTERN.fullmatch(fields[0]) is None
            or _SHA_BYTES_PATTERN.fullmatch(fields[2]) is None
        ):
            raise _AttemptFailedError("git ls-tree printed an unexpected entry")
        if fields[1] == b"blob":
            entries.append(TreeEntry(os.fsdecode(path), fields[2].decode("ascii")))
    return entries


async def read_blobs(repo_path: Path, object_ids: Sequence[str]) -> list[bytes]:
    """The contents of the blobs named by `object_ids`, in their order.

    Raises `ValueError` without invoking git for more than
    `READ_BLOBS_MAX_OBJECTS` IDs or an ID that is not 40 lowercase
    hexadecimal digits, and `GitCorruptionError` when an object is missing
    or not a blob, or the output has another form, after the read retries.
    """
    if isinstance(object_ids, str):
        raise ValueError("object_ids must be a sequence of object IDs")
    ids = list(object_ids)
    if len(ids) > READ_BLOBS_MAX_OBJECTS:
        raise ValueError(f"at most {READ_BLOBS_MAX_OBJECTS} object IDs per call")
    if any(
        not isinstance(object_id, str) or _SHA_PATTERN.fullmatch(object_id) is None
        for object_id in ids
    ):
        raise ValueError("object IDs must be 40 lowercase hexadecimal digits")
    if not ids:
        return []
    args = ("cat-file", "--batch")
    request = "".join(f"{object_id}\n" for object_id in ids).encode("ascii")

    async def attempt() -> list[bytes]:
        completed = await _run(
            (_git_dir(repo_path), *args),
            limit_seconds=READ_TIMEOUT_SECONDS,
            stdin=request,
        )
        if completed.returncode != 0:
            raise _AttemptFailedError(_describe(args, completed))
        return _parse_batch(completed.stdout, ids)

    return await _read_with_retries(attempt)


def _parse_batch(output: bytes, object_ids: list[str]) -> list[bytes]:
    """The contents of `git cat-file --batch` output for `object_ids`, in
    order; a missing object, another type, or any other form is a failed
    attempt."""
    contents: list[bytes] = []
    position = 0
    for object_id in object_ids:
        header_end = output.find(b"\n", position)
        if header_end < 0:
            raise _AttemptFailedError("git cat-file printed too few objects")
        fields = output[position:header_end].split(b" ")
        if fields[0] != object_id.encode("ascii") or len(fields) != 3:
            raise _AttemptFailedError(
                "git cat-file reported an object as missing or unexpected"
            )
        if fields[1] != b"blob" or not fields[2].isdigit():
            raise _AttemptFailedError("git cat-file reported an object that is no blob")
        start = header_end + 1
        end = start + int(fields[2])
        if output[end : end + 1] != b"\n":
            raise _AttemptFailedError("git cat-file printed a truncated object")
        contents.append(output[start:end])
        position = end + 1
    if position != len(output):
        raise _AttemptFailedError("git cat-file printed unexpected output")
    return contents


# --- Show operations --------------------------------------------------------


async def show_file(repo_path: Path, ref: str, file_path: str) -> bytes | None:
    """The content of `file_path` at `ref`, or `None` if the path does not
    exist there. Raises `GitFileError` for any other failure (no retry)."""
    command = (_git_dir(repo_path), "show", "--end-of-options", f"{ref}:{file_path}")
    try:
        completed = await _run(command, limit_seconds=SHOW_TIMEOUT_SECONDS)
    except _AttemptFailedError as failure:
        raise GitFileError(failure.detail) from None
    if completed.returncode == 0:
        return completed.stdout
    if completed.returncode == 128 and any(
        marker in completed.stderr for marker in _MISSING_PATH_MARKERS
    ):
        return None
    raise GitFileError(_describe(command, completed))


# --- Maintenance operations -------------------------------------------------


async def _discard_pack_temporaries(repo_path: Path) -> None:
    """Best-effort removal of the pack temporaries after a failed repack;
    a filesystem error is left to the next `fetch_origin()`."""
    with contextlib.suppress(OSError):
        await asyncio.to_thread(_remove_pack_temporaries, repo_path)


async def maintain(repo_path: Path) -> None:
    """Consolidate the clone's packs into a geometric progression, in the
    foreground, with one thread. Raises `GitMaintenanceError` (no retry)
    after removing what the failed repack left in `objects/pack/`; the
    clone stays intact."""
    command = (
        _git_dir(repo_path),
        "repack",
        "-d",
        "-n",
        "-q",
        f"--geometric={_GEOMETRIC_FACTOR}",
        f"--threads={_MAINTENANCE_THREADS}",
    )
    try:
        completed = await _run(command, limit_seconds=MAINTENANCE_TIMEOUT_SECONDS)
    except _AttemptFailedError as failure:
        reason = "timeout" if isinstance(failure.__cause__, TimeoutError) else "failed"
        await _discard_pack_temporaries(repo_path)
        raise GitMaintenanceError(failure.detail, reason=reason) from None
    if completed.returncode != 0:
        await _discard_pack_temporaries(repo_path)
        raise GitMaintenanceError(_describe(command, completed), reason="failed")


# --- Filesystem operations --------------------------------------------------


def _remove_tree(path: Path) -> None:
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        # Only raised for `path` itself: entries removed concurrently are
        # ignored by `rmtree`.
        if os.path.lexists(path):
            raise


async def delete_clone(path: Path) -> None:
    """Recursively delete the directory at `path`; no-op if it does not
    exist. Raises `OSError` unchanged for a filesystem rejection."""
    await asyncio.to_thread(_remove_tree, path)
