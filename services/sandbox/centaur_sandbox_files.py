#!/usr/bin/env python3
"""Read-only views of sandbox files and Git status for api-rs.

api-rs runs this helper through a one-shot pod exec with a single JSON
argument, for example ``{"op": "entries", "path": "workspace/src"}``. It never
writes to the sandbox. Every path is relative to the agent home and must stay
inside ``~/workspace``, ``~/branches``, or ``~/uploads`` after symlinks are
resolved. Opened descriptors are checked through ``/proc/self/fd`` so a path
swapped after validation cannot escape those roots.

The result is one JSON document on stdout. ``file`` writes a JSON header line
followed by the raw file bytes. Failures exit 1 with
``{"ok": false, "code": ..., "error": ...}`` on stdout.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT_NAMES = ("workspace", "branches", "uploads")
MAX_PATH_BYTES = 512
MAX_ENTRIES = 2000
# Directories larger than this are listed from the first entries scanned only.
MAX_SCANNED_ENTRIES = 50_000
DEFAULT_MAX_FILE_BYTES = 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_GIT_REPOS = 20
MAX_GIT_FILES_PER_REPO = 1000
# Bounds the path bytes in one git-status response so it stays under the
# api-rs stdout limit.
MAX_GIT_PATH_BYTES = 4 * 1024 * 1024
MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024
GIT_COMMAND_TIMEOUT_SECONDS = 8.0
CHECK_IGNORE_TIMEOUT_SECONDS = 4.0
GIT_STATUS_DEADLINE_SECONDS = 17.0
GIT_ENV = {
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_PAGER": "cat",
    "PAGER": "cat",
    "LC_ALL": "C",
}


class FilesError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def agent_home() -> Path:
    return Path(
        os.environ.get("CENTAUR_SANDBOX_FILES_HOME")
        or os.environ.get("HOME")
        or "/home/agent"
    )


def validate_path(path: object, *, allow_root: bool) -> list[str]:
    """Return the segments of a request path, or raise ``invalid_path``."""
    if not isinstance(path, str):
        raise FilesError("invalid_path", "path must be a string")
    if path == "":
        if allow_root:
            return []
        raise FilesError("invalid_path", "path is required")
    if len(path.encode("utf-8", "surrogatepass")) > MAX_PATH_BYTES:
        raise FilesError("invalid_path", f"path exceeds {MAX_PATH_BYTES} bytes")
    if "\x00" in path or "\\" in path:
        raise FilesError("invalid_path", "path contains a forbidden character")
    if path.startswith("/"):
        raise FilesError("invalid_path", "path must be relative to the agent home")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError as error:
        raise FilesError("invalid_path", "path must be valid UTF-8") from error
    segments = path.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise FilesError("invalid_path", "path contains an empty, '.', or '..' segment")
        if segment == ".git":
            raise FilesError("invalid_path", "path must not enter a .git directory")
    if segments[0] not in ROOT_NAMES:
        raise FilesError("invalid_path", "path must start with workspace, branches, or uploads")
    return segments


def resolved_roots(home: Path) -> dict[str, str]:
    roots = {}
    for name in ROOT_NAMES:
        try:
            real = os.path.realpath(home / name, strict=True)
        except OSError:
            continue
        if os.path.isdir(real):
            roots[name] = real
    return roots


def fd_real_path(fd: int) -> str:
    return os.readlink(f"/proc/self/fd/{fd}")


def contained(real: str, roots: dict[str, str]) -> str | None:
    """Return the root ``real`` is inside, if any, outside ``.git``."""
    for root in roots.values():
        if real == root or real.startswith(root.rstrip("/") + "/"):
            relative = real[len(root) :].strip("/")
            if relative and ".git" in relative.split("/"):
                return None
            return root
    return None


def open_contained(
    path: str, roots: dict[str, str], *, dir_fd: int | None = None
) -> tuple[int, os.stat_result, str]:
    """Open ``path`` with ``O_PATH`` and confirm the opened inode is contained.

    ``O_PATH`` opens neither FIFOs nor devices, so inspecting a hostile entry
    has no side effects. The containment check reads the kernel's view of the
    descriptor, not the path, so a concurrent rename or symlink swap is caught.
    """
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError as error:
        raise FilesError("not_found", "path does not exist") from error
    except NotADirectoryError as error:
        raise FilesError("not_found", "path does not exist") from error
    except PermissionError as error:
        raise FilesError("permission_denied", "path is not readable") from error
    except OSError as error:
        raise FilesError("not_found", f"path cannot be opened: {error.strerror}") from error
    try:
        real = fd_real_path(fd)
        if contained(real, roots) is None:
            raise FilesError("outside_root", "path resolves outside the readable roots")
        return fd, os.fstat(fd), real
    except BaseException:
        os.close(fd)
        raise


def reopen(fd: int, flags: int) -> int:
    """Reopen the inode behind an ``O_PATH`` descriptor for reading."""
    try:
        return os.open(f"/proc/self/fd/{fd}", flags | os.O_CLOEXEC)
    except PermissionError as error:
        raise FilesError("permission_denied", "path is not readable") from error
    except OSError as error:
        raise FilesError("not_found", f"path cannot be opened: {error.strerror}") from error


def mtime_ms(st: os.stat_result) -> int:
    return st.st_mtime_ns // 1_000_000


def entry_kind(mode: int) -> str | None:
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISREG(mode):
        return "file"
    return None


def root_entries(home: Path) -> dict:
    roots = resolved_roots(home)
    entries = []
    for name in ROOT_NAMES:
        real = roots.get(name)
        if real is None:
            continue
        try:
            st = os.stat(real)
        except OSError:
            continue
        entries.append(
            {
                "name": name,
                "path": name,
                "kind": "directory",
                "symlink": False,
                "size": None,
                "mtime_ms": mtime_ms(st),
                "ignored": False,
            }
        )
    return {"ok": True, "path": "", "entries": entries, "truncated": False}


def list_entries(home: Path, path: str) -> dict:
    validate_path(path, allow_root=True)
    if path == "":
        return root_entries(home)
    roots = resolved_roots(home)
    fd, st, real_dir = open_contained(str(home / path), roots)
    try:
        if not stat.S_ISDIR(st.st_mode):
            raise FilesError("not_a_directory", "path is not a directory")
        dir_fd = reopen(fd, os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK)
    finally:
        os.close(fd)
    entries = []
    scanned = 0
    truncated = False
    try:
        with os.scandir(dir_fd) as iterator:
            for item in iterator:
                scanned += 1
                if scanned > MAX_SCANNED_ENTRIES:
                    truncated = True
                    break
                entry = describe_entry(item.name, dir_fd, roots, path)
                if entry is not None:
                    entries.append(entry)
    finally:
        os.close(dir_fd)
    entries.sort(key=lambda entry: (entry["kind"] != "directory", entry["name"]))
    if len(entries) > MAX_ENTRIES:
        entries = entries[:MAX_ENTRIES]
        truncated = True
    mark_ignored(real_dir, entries)
    return {"ok": True, "path": path, "entries": entries, "truncated": truncated}


def describe_entry(name: str, dir_fd: int, roots: dict[str, str], parent: str) -> dict | None:
    if name == ".git":
        return None
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        # Undecodable names cannot be requested back through the API.
        return None
    child = f"{parent}/{name}"
    if len(child.encode("utf-8")) > MAX_PATH_BYTES:
        return None
    try:
        lst = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None
    symlink = stat.S_ISLNK(lst.st_mode)
    if symlink:
        try:
            fd, st, _ = open_contained(name, roots, dir_fd=dir_fd)
        except FilesError:
            return None
        os.close(fd)
    else:
        st = lst
    kind = entry_kind(st.st_mode)
    if kind is None:
        return None
    return {
        "name": name,
        "path": child,
        "kind": kind,
        "symlink": symlink,
        "size": st.st_size if kind == "file" else None,
        "mtime_ms": mtime_ms(st),
        "ignored": False,
    }


def mark_ignored(real_dir: str, entries: list[dict]) -> None:
    if not entries:
        return
    names = b"".join(entry["name"].encode("utf-8") + b"\x00" for entry in entries)
    try:
        result = run_git(
            ["check-ignore", "-z", "--stdin"],
            cwd=real_dir,
            stdin=names,
            timeout=CHECK_IGNORE_TIMEOUT_SECONDS,
        )
    except FilesError:
        return
    # 0: some names are ignored; 1: none are; 128: not a repository.
    if result.returncode != 0 or result.truncated:
        return
    ignored = {name.decode("utf-8", "replace") for name in result.stdout.split(b"\x00") if name}
    for entry in entries:
        if entry["name"] in ignored:
            entry["ignored"] = True


def read_file(home: Path, path: str, max_bytes: object) -> tuple[dict, bytes]:
    validate_path(path, allow_root=False)
    if (
        not isinstance(max_bytes, int)
        or isinstance(max_bytes, bool)
        or not 1 <= max_bytes <= MAX_FILE_BYTES
    ):
        raise FilesError("invalid_max_bytes", f"max_bytes must be between 1 and {MAX_FILE_BYTES}")
    roots = resolved_roots(home)
    fd, st, _ = open_contained(str(home / path), roots)
    try:
        if not stat.S_ISREG(st.st_mode):
            raise FilesError("not_a_file", "path is not a regular file")
        file_fd = reopen(fd, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    finally:
        os.close(fd)
    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise FilesError("not_a_file", "path is not a regular file")
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(file_fd, min(remaining, 256 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(file_fd)
    contents = b"".join(chunks)
    truncated = len(contents) > max_bytes
    contents = contents[:max_bytes]
    header = {
        "ok": True,
        "path": path,
        "size": st.st_size,
        "mtime_ms": mtime_ms(st),
        "truncated": truncated,
    }
    return header, contents


class GitResult:
    def __init__(self, returncode: int, stdout: bytes, truncated: bool) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.truncated = truncated


def run_git(
    args: list[str],
    *,
    cwd: str,
    stdin: bytes | None = None,
    timeout: float = GIT_COMMAND_TIMEOUT_SECONDS,
    limit: int = MAX_GIT_OUTPUT_BYTES,
) -> GitResult:
    """Run git with argv only, no optional locks, no prompts, and bounded output."""
    env = dict(os.environ)
    env.update(GIT_ENV)
    command = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", *args]
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as error:
        raise FilesError("git_unavailable", "git is not available") from error
    timer = threading.Timer(timeout, process.kill)
    timer.start()
    try:
        if stdin is not None:
            writer = threading.Thread(target=_write_stdin, args=(process, stdin), daemon=True)
            writer.start()
        chunks = []
        size = 0
        truncated = False
        assert process.stdout is not None
        while True:
            chunk = process.stdout.read(64 * 1024)
            if not chunk:
                break
            if size + len(chunk) > limit:
                chunks.append(chunk[: limit - size])
                truncated = True
                process.kill()
                break
            chunks.append(chunk)
            size += len(chunk)
        process.stdout.close()
        returncode = process.wait()
    finally:
        timer.cancel()
    timed_out = returncode < 0 and not truncated
    if timed_out:
        raise FilesError("git_timeout", "git timed out")
    return GitResult(returncode, b"".join(chunks), truncated)


def _write_stdin(process: subprocess.Popen, data: bytes) -> None:
    assert process.stdin is not None
    try:
        process.stdin.write(data)
    except OSError:
        pass
    finally:
        try:
            process.stdin.close()
        except OSError:
            pass


def git_repo_candidates(home: Path) -> list[tuple[str, str]]:
    """Return ``(api path, real path)`` for the workspace and branch clones."""
    roots = resolved_roots(home)
    candidates = []
    if "workspace" in roots:
        candidates.append(("workspace", roots["workspace"]))
    branches = roots.get("branches")
    if branches is not None:
        for org in sorted_dir_names(branches):
            for repo in sorted_dir_names(os.path.join(branches, org)):
                candidates.append((f"branches/{org}/{repo}", os.path.join(branches, org, repo)))
    repos = []
    for api_path, candidate in candidates:
        try:
            real = os.path.realpath(candidate, strict=True)
        except OSError:
            continue
        if contained(real, roots) is None or not os.path.isdir(real):
            continue
        git_dir = os.path.join(real, ".git")
        if not os.path.lexists(git_dir):
            continue
        repos.append((repo_mtime_ns(real), api_path, real))
    repos.sort(key=lambda repo: (-repo[0], repo[1]))
    return [(api_path, real) for _, api_path, real in repos]


def sorted_dir_names(path: str) -> list[str]:
    try:
        with os.scandir(path) as iterator:
            names = [
                item.name
                for item in iterator
                if item.name != ".git" and item.is_dir(follow_symlinks=True)
            ]
    except OSError:
        return []
    return sorted(names)[:MAX_SCANNED_ENTRIES]


def repo_mtime_ns(real: str) -> int:
    newest = 0
    for candidate in (real, os.path.join(real, ".git"), os.path.join(real, ".git", "index")):
        try:
            newest = max(newest, os.stat(candidate).st_mtime_ns)
        except OSError:
            continue
    return newest


def parse_porcelain_v2(output: bytes, budget: list[int]) -> dict:
    """Parse ``git status --porcelain=v2 --branch -z`` output."""
    repo = {
        "branch": None,
        "head": None,
        "upstream": None,
        "ahead": None,
        "behind": None,
        "files": [],
        "truncated": False,
    }
    records = output.split(b"\x00")
    index = 0
    while index < len(records):
        record = records[index].decode("utf-8", "replace")
        index += 1
        if not record:
            continue
        if record.startswith("# "):
            parse_branch_header(record[2:], repo)
            continue
        kind = record[0]
        orig_path = None
        if kind == "1":
            parts = record.split(" ", 8)
            if len(parts) < 9:
                continue
            xy, path = parts[1], parts[8]
        elif kind == "2":
            parts = record.split(" ", 9)
            if len(parts) < 10:
                continue
            xy, path = parts[1], parts[9]
            if index < len(records):
                orig_path = records[index].decode("utf-8", "replace")
                index += 1
        elif kind == "u":
            parts = record.split(" ", 10)
            if len(parts) < 11:
                continue
            xy, path = parts[1], parts[10]
        elif kind == "?":
            xy, path = "??", record[2:]
        else:
            continue
        if len(repo["files"]) >= MAX_GIT_FILES_PER_REPO:
            repo["truncated"] = True
            continue
        cost = len(path.encode("utf-8")) + len((orig_path or "").encode("utf-8"))
        if budget[0] < cost:
            repo["truncated"] = True
            continue
        budget[0] -= cost
        repo["files"].append(
            {
                "path": path,
                "orig_path": orig_path,
                "index": xy[0] if len(xy) == 2 else "?",
                "worktree": xy[1] if len(xy) == 2 else "?",
                "conflicted": kind == "u",
                "untracked": kind == "?",
            }
        )
    return repo


def parse_branch_header(header: str, repo: dict) -> None:
    key, _, value = header.partition(" ")
    if key == "branch.oid":
        repo["head"] = None if value == "(initial)" else value
    elif key == "branch.head":
        repo["branch"] = None if value == "(detached)" else value
    elif key == "branch.upstream":
        repo["upstream"] = value
    elif key == "branch.ab":
        for part in value.split():
            try:
                if part.startswith("+"):
                    repo["ahead"] = int(part[1:])
                elif part.startswith("-"):
                    repo["behind"] = int(part[1:])
            except ValueError:
                continue


def git_status(home: Path) -> dict:
    deadline = time.monotonic() + GIT_STATUS_DEADLINE_SECONDS
    candidates = git_repo_candidates(home)
    truncated = len(candidates) > MAX_GIT_REPOS
    budget = [MAX_GIT_PATH_BYTES]
    repos = []
    for api_path, real in candidates[:MAX_GIT_REPOS]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            truncated = True
            break
        repos.append(repo_status(api_path, real, min(remaining, GIT_COMMAND_TIMEOUT_SECONDS), budget))
    return {"ok": True, "repos": repos, "truncated": truncated}


def repo_status(api_path: str, real: str, timeout: float, budget: list[int]) -> dict:
    try:
        result = run_git(
            [
                "status",
                "--porcelain=v2",
                "--branch",
                "-z",
                "--untracked-files=normal",
                "--ignore-submodules=dirty",
            ],
            cwd=real,
            timeout=timeout,
        )
    except FilesError as error:
        return empty_repo(api_path, error.message)
    if result.returncode != 0 and not result.truncated:
        return empty_repo(api_path, "git status failed")
    repo = parse_porcelain_v2(result.stdout, budget)
    repo["path"] = api_path
    repo["error"] = None
    if result.truncated:
        repo["truncated"] = True
    return repo


def empty_repo(api_path: str, error: str) -> dict:
    return {
        "path": api_path,
        "branch": None,
        "head": None,
        "upstream": None,
        "ahead": None,
        "behind": None,
        "files": [],
        "truncated": False,
        "error": error,
    }


def run(argv: list[str], stdout) -> int:
    home = agent_home()
    try:
        if len(argv) != 2:
            raise FilesError("invalid_request", "expected one JSON request argument")
        try:
            request = json.loads(argv[1])
        except json.JSONDecodeError as error:
            raise FilesError("invalid_request", "request is not valid JSON") from error
        if not isinstance(request, dict):
            raise FilesError("invalid_request", "request must be a JSON object")
        op = request.get("op")
        if op == "entries":
            write_json(stdout, list_entries(home, request.get("path", "")))
        elif op == "file":
            header, contents = read_file(
                home, request.get("path", ""), request.get("max_bytes", DEFAULT_MAX_FILE_BYTES)
            )
            stdout.write(json.dumps(header, separators=(",", ":")).encode("utf-8") + b"\n")
            stdout.write(contents)
        elif op == "git-status":
            write_json(stdout, git_status(home))
        else:
            raise FilesError("invalid_request", "unknown op")
    except FilesError as error:
        write_json(stdout, {"ok": False, "code": error.code, "error": error.message})
        stdout.flush()
        return 1
    stdout.flush()
    return 0


def write_json(stdout, value: dict) -> None:
    stdout.write(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def main() -> int:
    return run(sys.argv, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
