from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import centaur_sandbox_files as files


def run_helper(home: Path, request: dict) -> tuple[int, bytes]:
    out = io.BytesIO()
    with mock.patch.dict(os.environ, {"CENTAUR_SANDBOX_FILES_HOME": str(home)}):
        code = files.run(["centaur-sandbox-files", json.dumps(request)], out)
    return code, out.getvalue()


def run_json(home: Path, request: dict) -> tuple[int, dict]:
    code, output = run_helper(home, request)
    return code, json.loads(output)


def git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
    )


class PathValidationTest(unittest.TestCase):
    def test_accepts_paths_under_the_readable_roots(self) -> None:
        for path in ("workspace", "branches/acme/repo", "uploads/report.pdf", "workspace/-x"):
            self.assertEqual(files.validate_path(path, allow_root=False), path.split("/"))
        self.assertEqual(files.validate_path("", allow_root=True), [])

    def test_rejects_unsafe_paths(self) -> None:
        for path in (
            "",
            "/workspace",
            "workspace/",
            "workspace//a",
            "workspace/./a",
            "workspace/../etc",
            "workspace/.git",
            "workspace/repo/.git/config",
            "workspace\\a",
            "workspace/a\x00b",
            "tmp/a",
            ".ssh/id_rsa",
            "workspace/" + "a" * 600,
        ):
            with self.subTest(path=path):
                with self.assertRaises(files.FilesError) as raised:
                    files.validate_path(path, allow_root=False)
                self.assertEqual(raised.exception.code, "invalid_path")

    def test_counts_the_limit_in_utf8_bytes(self) -> None:
        path = "workspace/" + "é" * 251
        self.assertEqual(len(path.encode("utf-8")), 512)
        files.validate_path(path, allow_root=False)
        with self.assertRaises(files.FilesError):
            files.validate_path(path + "é", allow_root=False)


class SandboxFilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.home = base / "home"
        self.outside = base / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("secret")
        for name in ("workspace", "branches", "uploads"):
            (self.home / name).mkdir(parents=True)
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "id_rsa").write_text("key")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_root_listing_shows_only_existing_roots(self) -> None:
        shutil.rmtree(self.home / "uploads")
        code, body = run_json(self.home, {"op": "entries", "path": ""})
        self.assertEqual(code, 0)
        self.assertEqual([entry["path"] for entry in body["entries"]], ["workspace", "branches"])

    def test_listing_sorts_directories_first_and_skips_unsafe_entries(self) -> None:
        workspace = self.home / "workspace"
        (workspace / "b.txt").write_text("b")
        (workspace / "a.txt").write_text("a")
        (workspace / "zdir").mkdir()
        (workspace / ".git").mkdir()
        os.mkfifo(workspace / "pipe")
        (workspace / "inside").symlink_to(workspace / "a.txt")
        (workspace / "escape").symlink_to(self.outside / "secret.txt")
        (workspace / "escape-dir").symlink_to(self.outside)
        (workspace / "dangling").symlink_to(workspace / "missing")
        (workspace / "ssh").symlink_to(self.home / ".ssh")

        code, body = run_json(self.home, {"op": "entries", "path": "workspace"})

        self.assertEqual(code, 0)
        self.assertEqual(
            [entry["name"] for entry in body["entries"]], ["zdir", "a.txt", "b.txt", "inside"]
        )
        inside = body["entries"][3]
        self.assertEqual(inside["kind"], "file")
        self.assertTrue(inside["symlink"])
        self.assertEqual(inside["path"], "workspace/inside")
        self.assertFalse(body["truncated"])

    def test_listing_caps_entries(self) -> None:
        directory = self.home / "uploads" / "many"
        directory.mkdir()
        for index in range(files.MAX_ENTRIES + 5):
            (directory / f"f{index:05}").touch()
        code, body = run_json(self.home, {"op": "entries", "path": "uploads/many"})
        self.assertEqual(code, 0)
        self.assertEqual(len(body["entries"]), files.MAX_ENTRIES)
        self.assertTrue(body["truncated"])

    def test_listing_marks_git_ignored_entries(self) -> None:
        repo = self.home / "workspace"
        git(repo, "init", "-q")
        (repo / ".gitignore").write_text("build/\n*.log\n")
        (repo / "build").mkdir()
        (repo / "debug.log").write_text("x")
        (repo / "main.py").write_text("x")
        code, body = run_json(self.home, {"op": "entries", "path": "workspace"})
        self.assertEqual(code, 0)
        ignored = {entry["name"]: entry["ignored"] for entry in body["entries"]}
        self.assertEqual(
            ignored, {"build": True, ".gitignore": False, "debug.log": True, "main.py": False}
        )

    def test_listing_rejects_escaping_and_missing_directories(self) -> None:
        (self.home / "workspace" / "out").symlink_to(self.outside)
        (self.home / "workspace" / "file").write_text("x")
        cases = {
            "workspace/out": "outside_root",
            "workspace/missing": "not_found",
            "workspace/file": "not_a_directory",
            "workspace/../.ssh": "invalid_path",
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                code, body = run_json(self.home, {"op": "entries", "path": path})
                self.assertEqual(code, 1)
                self.assertEqual(body["code"], expected)
                self.assertFalse(body["ok"])

    def test_symlinked_root_is_resolved_before_containment(self) -> None:
        shutil.rmtree(self.home / "uploads")
        real_uploads = self.outside / "uploads"
        real_uploads.mkdir()
        (real_uploads / "doc.txt").write_text("doc")
        (self.home / "uploads").symlink_to(real_uploads)
        code, header = self.read(self.home, "uploads/doc.txt")
        self.assertEqual(code, 0)
        self.assertEqual(header[1], b"doc")

    def read(self, home: Path, path: str, max_bytes: int | None = None):
        request = {"op": "file", "path": path}
        if max_bytes is not None:
            request["max_bytes"] = max_bytes
        code, output = run_helper(home, request)
        if code != 0:
            return code, json.loads(output)
        header, _, contents = output.partition(b"\n")
        return code, (json.loads(header), contents)

    def test_file_reads_regular_files(self) -> None:
        (self.home / "workspace" / "notes.md").write_bytes(b"hello\n")
        code, (header, contents) = self.read(self.home, "workspace/notes.md")
        self.assertEqual(code, 0)
        self.assertEqual(contents, b"hello\n")
        self.assertEqual(header["size"], 6)
        self.assertFalse(header["truncated"])
        self.assertEqual(header["path"], "workspace/notes.md")

    def test_file_truncates_at_max_bytes(self) -> None:
        (self.home / "workspace" / "big.txt").write_bytes(b"abcdef")
        code, (header, contents) = self.read(self.home, "workspace/big.txt", 4)
        self.assertEqual(code, 0)
        self.assertEqual(contents, b"abcd")
        self.assertTrue(header["truncated"])
        self.assertEqual(header["size"], 6)

    def test_file_rejects_unsafe_targets(self) -> None:
        workspace = self.home / "workspace"
        os.mkfifo(workspace / "pipe")
        (workspace / "dir").mkdir()
        (workspace / "escape").symlink_to(self.outside / "secret.txt")
        (workspace / "key").symlink_to(self.home / ".ssh" / "id_rsa")
        git(workspace, "init", "-q")
        (workspace / "gitcfg").symlink_to(workspace / ".git" / "config")
        cases = {
            "workspace/pipe": "not_a_file",
            "workspace/dir": "not_a_file",
            "workspace/escape": "outside_root",
            "workspace/key": "outside_root",
            "workspace/gitcfg": "outside_root",
            "workspace/.git/config": "invalid_path",
            "workspace/missing": "not_found",
            "": "invalid_path",
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                code, body = self.read(self.home, path)
                self.assertEqual(code, 1)
                self.assertEqual(body["code"], expected)

    def test_file_validates_max_bytes(self) -> None:
        (self.home / "workspace" / "a").write_text("a")
        for value in (0, files.MAX_FILE_BYTES + 1, "5", True):
            with self.subTest(value=value):
                code, body = self.read(self.home, "workspace/a", value)
                self.assertEqual(code, 1)
                self.assertEqual(body["code"], "invalid_max_bytes")

    def test_invalid_requests_are_rejected(self) -> None:
        out = io.BytesIO()
        self.assertEqual(files.run(["centaur-sandbox-files"], out), 1)
        self.assertEqual(json.loads(out.getvalue())["code"], "invalid_request")
        code, body = run_json(self.home, {"op": "write"})
        self.assertEqual(code, 1)
        self.assertEqual(body["code"], "invalid_request")

    def test_git_status_reports_workspace_and_branch_clones(self) -> None:
        workspace = self.home / "workspace"
        git(workspace, "init", "-q", "-b", "main")
        (workspace / "tracked.txt").write_text("one")
        git(workspace, "add", "tracked.txt")
        git(workspace, "commit", "-q", "-m", "init")
        (workspace / "tracked.txt").write_text("two")
        (workspace / "new.txt").write_text("new")

        clone = self.home / "branches" / "acme" / "widgets"
        clone.mkdir(parents=True)
        git(clone, "init", "-q", "-b", "feature")
        (clone / "a.txt").write_text("a")
        git(clone, "add", "a.txt")
        (self.home / "branches" / "acme" / "not-a-repo").mkdir()
        # The clone is the most recently touched repository.
        os.utime(workspace / ".git" / "index", (1, 1))
        os.utime(workspace / ".git", (1, 1))
        os.utime(workspace, (1, 1))

        code, body = run_json(self.home, {"op": "git-status"})

        self.assertEqual(code, 0)
        self.assertFalse(body["truncated"])
        self.assertEqual([repo["path"] for repo in body["repos"]], ["branches/acme/widgets", "workspace"])
        clone_status, workspace_status = body["repos"]
        self.assertEqual(clone_status["branch"], "feature")
        self.assertIsNone(clone_status["head"])
        self.assertEqual(
            [(f["path"], f["index"], f["worktree"]) for f in clone_status["files"]],
            [("a.txt", "A", ".")],
        )
        self.assertEqual(workspace_status["branch"], "main")
        self.assertEqual(len(workspace_status["head"]), 40)
        self.assertEqual(
            sorted((f["path"], f["index"], f["worktree"], f["untracked"]) for f in workspace_status["files"]),
            [("new.txt", "?", "?", True), ("tracked.txt", ".", "M", False)],
        )

    def test_git_status_caps_repositories(self) -> None:
        for index in range(files.MAX_GIT_REPOS + 2):
            repo = self.home / "branches" / "acme" / f"r{index:02}"
            repo.mkdir(parents=True)
            git(repo, "init", "-q")
        code, body = run_json(self.home, {"op": "git-status"})
        self.assertEqual(code, 0)
        self.assertEqual(len(body["repos"]), files.MAX_GIT_REPOS)
        self.assertTrue(body["truncated"])

    def test_git_status_ignores_branch_symlinks_that_escape(self) -> None:
        outside_repo = self.outside / "repo"
        outside_repo.mkdir()
        git(outside_repo, "init", "-q")
        (self.home / "branches" / "acme").mkdir()
        (self.home / "branches" / "acme" / "evil").symlink_to(outside_repo)
        code, body = run_json(self.home, {"op": "git-status"})
        self.assertEqual(code, 0)
        self.assertEqual(body["repos"], [])

    def test_git_commands_disable_locks_prompts_and_fsmonitor(self) -> None:
        with mock.patch.object(files.subprocess, "Popen", wraps=files.subprocess.Popen) as popen:
            files.run_git(["--version"], cwd=str(self.home))
        command = popen.call_args.args[0]
        env = popen.call_args.kwargs["env"]
        self.assertEqual(command[:3], ["git", "-c", "core.fsmonitor=false"])
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")


class PorcelainParserTest(unittest.TestCase):
    def test_parses_renames_conflicts_and_branch_headers(self) -> None:
        output = b"\x00".join(
            [
                b"# branch.oid 0123456789abcdef0123456789abcdef01234567",
                b"# branch.head feature",
                b"# branch.upstream origin/feature",
                b"# branch.ab +2 -3",
                b"2 R. N... 100644 100644 100644 aaaa bbbb R100 new name.txt",
                b"old name.txt",
                b"u UU N... 100644 100644 100644 100644 aaaa bbbb cccc both.txt",
                b"? untracked dir/",
                b"",
            ]
        )
        repo = files.parse_porcelain_v2(output, [1_000_000])
        self.assertEqual(repo["branch"], "feature")
        self.assertEqual(repo["upstream"], "origin/feature")
        self.assertEqual((repo["ahead"], repo["behind"]), (2, 3))
        self.assertEqual(
            [(f["path"], f["orig_path"], f["index"], f["worktree"], f["conflicted"]) for f in repo["files"]],
            [
                ("new name.txt", "old name.txt", "R", ".", False),
                ("both.txt", None, "U", "U", True),
                ("untracked dir/", None, "?", "?", False),
            ],
        )

    def test_caps_files_per_repository(self) -> None:
        output = b"\x00".join(b"? f%d" % index for index in range(files.MAX_GIT_FILES_PER_REPO + 3))
        repo = files.parse_porcelain_v2(output, [10_000_000])
        self.assertEqual(len(repo["files"]), files.MAX_GIT_FILES_PER_REPO)
        self.assertTrue(repo["truncated"])

    def test_detached_and_initial_heads(self) -> None:
        repo = files.parse_porcelain_v2(b"# branch.oid (initial)\x00# branch.head (detached)\x00", [1])
        self.assertIsNone(repo["branch"])
        self.assertIsNone(repo["head"])


if __name__ == "__main__":
    unittest.main()
