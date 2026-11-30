import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins" / "owasp-sentinel" / "scripts"))

import fixbench as fb  # noqa: E402

HOOK = "#!/bin/sh\necho ran > \"$(git rev-parse --git-common-dir)/hook-ran\"\nexit 1\n"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def run(repo, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fb.main(["--repo", str(repo), *args])
    return code, out.getvalue(), err.getvalue()


def init_repo(path):
    git(path, "init", "-q", "-b", "main")
    (path / "app.js").write_text("const a = 1;\nconst b = 2;\n", encoding="utf-8")
    (path / "db.js").write_text("query(x);\n", encoding="utf-8")
    git(path, "add", "-A")
    git(path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")


def install_failing_hooks(repo):
    hooks = repo / ".git" / "hooks"
    for name in ("pre-commit", "post-checkout", "commit-msg"):
        (hooks / name).write_text(HOOK, encoding="utf-8", newline="\n")
        (hooks / name).chmod(0o755)


class FixbenchTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.repo = Path(self._tmp.name) / "repo"
        self.repo.mkdir()
        init_repo(self.repo)
        self.head = git(self.repo, "rev-parse", "HEAD").stdout.strip()

    def tearDown(self):
        git(self.repo, "worktree", "remove", "--force", "--force", *self._worktrees())
        self._tmp.cleanup()

    def _worktrees(self):
        state = self.repo / ".owasp-sentinel" / "fixbench.json"
        if not state.exists():
            return []
        path = json.loads(state.read_text(encoding="utf-8")).get("path")
        return [path] if path and Path(path).exists() else []

    def start(self):
        code, out, err = run(self.repo, "start")
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def edit(self, wt, name, text):
        (Path(wt) / name).write_text(text, encoding="utf-8", newline="\n")

    def checkpoint(self, group):
        code, out, err = run(self.repo, "checkpoint", "--group", group)
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def state(self):
        return json.loads((self.repo / ".owasp-sentinel" / "fixbench.json").read_text(encoding="utf-8"))

    def test_start_creates_detached_worktree_and_ignored_state(self):
        info = self.start()
        wt = Path(info["path"])
        self.assertTrue(wt.is_dir())
        self.assertTrue(wt.is_absolute())
        self.assertEqual(wt.parent, (self.repo / ".owasp-sentinel" / "worktrees").resolve())
        self.assertFalse(info["dirtyMainTree"])
        self.assertEqual(git(wt, "rev-parse", "HEAD").stdout.strip(), self.head)
        self.assertNotEqual(git(wt, "symbolic-ref", "-q", "HEAD").returncode, 0, "worktree must be detached")
        state = self.state()
        self.assertEqual(state["base"], self.head)
        self.assertEqual(state["status"], "active")
        self.assertEqual(state["session"], info["session"])
        self.assertIn("createdAt", state)
        self.assertEqual((self.repo / ".owasp-sentinel" / ".gitignore").read_text(encoding="utf-8"), "*\n")
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout, "")
        self.assertEqual(git(self.repo, "branch", "--list").stdout.split(), ["*", "main"])

    def test_second_start_is_refused(self):
        self.start()
        code, _, err = run(self.repo, "start")
        self.assertEqual(code, 1)
        self.assertIn("apply", err)
        self.assertIn("discard", err)

    def test_start_requires_a_commit(self):
        empty = Path(self._tmp.name) / "empty"
        empty.mkdir()
        git(empty, "init", "-q")
        code, _, err = run(empty, "start")
        self.assertEqual(code, 1)
        self.assertIn("commit", err)

    def test_checkpoint_writes_group_and_cumulative_patches_without_hooks(self):
        install_failing_hooks(self.repo)
        info = self.start()
        wt = info["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        first = self.checkpoint("G1")
        self.edit(wt, "db.js", "query([x]);\n")
        self.edit(wt, "new.test.js", "test();\n")
        self.checkpoint("G2")

        patches = self.repo / ".owasp-sentinel" / "patches"
        g1 = (patches / "G1.patch").read_text(encoding="utf-8")
        g2 = (patches / "G2.patch").read_text(encoding="utf-8")
        all_ = (patches / "all.patch").read_text(encoding="utf-8")
        self.assertIn("app.js", g1)
        self.assertNotIn("db.js", g1)
        self.assertIn("db.js", g2)
        self.assertIn("new.test.js", g2)
        self.assertNotIn("app.js", g2)
        for name in ("app.js", "db.js", "new.test.js"):
            self.assertIn(name, all_)
        self.assertEqual(first["patch"], str((patches / "G1.patch").resolve()))
        self.assertEqual([g["group"] for g in self.state()["groups"]], ["G1", "G2"])

        hook_marker = self.repo / ".git" / "hook-ran"
        self.assertFalse(hook_marker.exists(), "checkpoint/start must not run the repo hooks")
        self.assertNotEqual(git(wt, "symbolic-ref", "-q", "HEAD").returncode, 0)
        self.assertEqual(git(self.repo, "rev-parse", "main").stdout.strip(), self.head)
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout, "")
        # The hook is real: a normal commit in the user's repo runs it and fails.
        sanity = git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "--allow-empty", "-m", "x")
        self.assertNotEqual(sanity.returncode, 0)
        self.assertTrue(hook_marker.exists())

    def test_checkpoint_without_changes_errors(self):
        self.start()
        code, _, err = run(self.repo, "checkpoint", "--group", "G1")
        self.assertEqual(code, 1)
        self.assertIn("no changes", err)

    def test_checkpoint_same_group_again_amends_it(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("G1")
        self.edit(wt, "db.js", "query([x]);\n")
        self.checkpoint("G1")
        self.assertEqual([g["group"] for g in self.state()["groups"]], ["G1"])
        g1 = (self.repo / ".owasp-sentinel" / "patches" / "G1.patch").read_text(encoding="utf-8")
        self.assertIn("app.js", g1)
        self.assertIn("db.js", g1)

    def test_revert_drops_only_the_last_group(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("G1")
        self.edit(wt, "db.js", "query([x]);\n")
        self.checkpoint("G2")

        code, _, err = run(self.repo, "revert", "--group", "G1")
        self.assertEqual(code, 1)
        self.assertIn("G2", err)

        code, _, err = run(self.repo, "revert", "--group", "G2")
        self.assertEqual(code, 0, err)
        patches = self.repo / ".owasp-sentinel" / "patches"
        self.assertFalse((patches / "G2.patch").exists())
        self.assertTrue((patches / "G1.patch").exists())
        all_ = (patches / "all.patch").read_text(encoding="utf-8")
        self.assertIn("app.js", all_)
        self.assertNotIn("db.js", all_)
        self.assertEqual((Path(wt) / "db.js").read_text(encoding="utf-8"), "query(x);\n")
        self.assertEqual((Path(wt) / "app.js").read_text(encoding="utf-8"), "const a = 1;\nconst b = 3;\n")
        self.assertEqual([g["group"] for g in self.state()["groups"]], ["G1"])

    def test_apply_on_clean_main_tree(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.edit(wt, "new.test.js", "test();\n")
        self.checkpoint("G1")
        code, out, err = run(self.repo, "apply")
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["applied"])
        self.assertEqual(sorted(result["files"]), ["app.js", "new.test.js"])
        status = git(self.repo, "status", "--porcelain").stdout
        self.assertIn("app.js", status)
        self.assertIn("new.test.js", status)
        self.assertEqual((self.repo / "app.js").read_text(encoding="utf-8").replace("\r\n", "\n"), "const a = 1;\nconst b = 3;\n")
        self.assertEqual(git(self.repo, "rev-parse", "HEAD").stdout.strip(), self.head)
        self.assertEqual(git(self.repo, "symbolic-ref", "HEAD").stdout.strip(), "refs/heads/main")

    def test_apply_with_conflict_changes_nothing(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("G1")
        self.edit(self.repo, "app.js", "const a = 1;\nconst b = 99;\n")
        code, out, _ = run(self.repo, "apply")
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertFalse(result["applied"])
        self.assertIn("app.js", result["conflicts"])
        self.assertEqual((self.repo / "app.js").read_text(encoding="utf-8"), "const a = 1;\nconst b = 99;\n")
        self.assertEqual(git(self.repo, "diff", "--cached", "--name-only").stdout, "")

    def test_apply_conflict_with_committed_change_changes_nothing(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.edit(wt, "db.js", "query([x]);\n")
        self.checkpoint("g1")
        self.edit(self.repo, "app.js", "const a = 1;\nconst b = 99;\n")
        git(self.repo, "add", "app.js")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "user")
        index = (self.repo / ".git" / "index").read_bytes()
        before = {n: (self.repo / n).read_bytes() for n in ("app.js", "db.js")}
        code, out, _ = run(self.repo, "apply")
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertFalse(result["applied"])
        self.assertIn("app.js", result["conflicts"])
        self.assertIn("--3way", result["hint"])
        self.assertIn("all.patch", result["hint"])
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout, "")
        self.assertEqual({n: (self.repo / n).read_bytes() for n in before}, before)
        self.assertEqual((self.repo / ".git" / "index").read_bytes(), index)

    def test_start_runs_no_hooks_and_leaves_the_index_alone(self):
        install_failing_hooks(self.repo)
        log = self.repo / ".git" / "index-hook.log"
        hook = self.repo / ".git" / "hooks" / "post-index-change"
        hook.write_text(f"#!/bin/sh\necho ran >> '{log.as_posix()}'\n", encoding="utf-8", newline="\n")
        hook.chmod(0o755)
        (self.repo / "untracked.txt").write_text("x\n", encoding="utf-8")
        # make the stat cache stale so a refreshing status would rewrite the index
        for name in ("app.js", "db.js"):
            p = self.repo / name
            p.write_bytes(p.read_bytes())
        index = self.repo / ".git" / "index"
        before = (index.read_bytes(), index.stat().st_mtime_ns)
        info = self.start()
        self.assertTrue(info["dirtyMainTree"])
        self.assertFalse(log.exists(), "start must not fire post-index-change")
        self.assertFalse((self.repo / ".git" / "hook-ran").exists())
        self.assertEqual((index.read_bytes(), index.stat().st_mtime_ns), before)

    def test_revision_that_undoes_the_fix_withdraws_the_group(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("g0")
        self.edit(wt, "db.js", "query([x]);\n")
        first = self.checkpoint("g1")
        (Path(wt) / "db.js").write_bytes(git(wt, "show", f"{first['parent']}:db.js").stdout.encode())
        code, out, err = run(self.repo, "checkpoint", "--group", "g1")
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["withdrawn"])
        self.assertEqual([g["group"] for g in self.state()["groups"]], ["g0"])
        patches = self.repo / ".owasp-sentinel" / "patches"
        self.assertFalse((patches / "g1.patch").exists())
        self.assertNotIn("db.js", (patches / "all.patch").read_text(encoding="utf-8"))
        self.assertEqual(git(wt, "rev-parse", "HEAD").stdout.strip(), first["parent"])

    def test_failed_amend_commit_leaves_state_unchanged(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        first = self.checkpoint("g1")
        self.edit(wt, "db.js", "query([x]);\n")
        state_before = (self.repo / ".owasp-sentinel" / "fixbench.json").read_bytes()
        patch_before = (self.repo / ".owasp-sentinel" / "patches" / "all.patch").read_bytes()
        real = fb._git

        def failing(cwd, *args, **kw):
            if "commit" in args:
                if kw.get("check", True):
                    raise fb.FindingsError("git commit failed: simulated")
                return subprocess.CompletedProcess(args, 1, b"", b"simulated")
            return real(cwd, *args, **kw)

        with mock.patch.object(fb, "_git", failing):
            code, _, err = run(self.repo, "checkpoint", "--group", "g1")
        self.assertEqual(code, 1)
        self.assertTrue(err.strip().removeprefix("error:").strip())
        self.assertEqual(git(wt, "rev-parse", "HEAD").stdout.strip(), first["commit"])
        self.assertEqual((self.repo / ".owasp-sentinel" / "fixbench.json").read_bytes(), state_before)
        self.assertEqual((self.repo / ".owasp-sentinel" / "patches" / "all.patch").read_bytes(), patch_before)

    def test_discard_removes_worktree_and_keeps_patches(self):
        wt = self.start()["path"]
        self.edit(wt, "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("G1")
        code, _, err = run(self.repo, "discard")
        self.assertEqual(code, 0, err)
        self.assertFalse(Path(wt).exists())
        self.assertNotIn(Path(wt).name, git(self.repo, "worktree", "list").stdout)
        self.assertTrue((self.repo / ".owasp-sentinel" / "patches" / "G1.patch").exists())
        self.assertEqual(self.state()["status"], "closed")
        code, out, err = run(self.repo, "apply")  # the kept patch can still be applied later
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["files"], ["app.js"])
        self.start()  # a new session can start after discard

    def test_dirty_main_tree_sets_flag(self):
        self.edit(self.repo, "db.js", "query(y);\n")
        info = self.start()
        self.assertTrue(info["dirtyMainTree"])
        self.assertTrue(info["warning"])
        self.assertTrue(self.state()["dirtyMainTree"])
        # The worktree is based on HEAD, not on the dirty file.
        self.assertEqual((Path(info["path"]) / "db.js").read_text(encoding="utf-8").replace("\r\n", "\n"), "query(x);\n")
        self.edit(info["path"], "app.js", "const a = 1;\nconst b = 3;\n")
        self.checkpoint("G1")
        code, _, err = run(self.repo, "apply")
        self.assertEqual(code, 0, err)
        self.assertEqual((self.repo / "db.js").read_text(encoding="utf-8"), "query(y);\n")

    def test_status_prints_session(self):
        info = self.start()
        code, out, _ = run(self.repo, "status")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["session"], info["session"])


if __name__ == "__main__":
    unittest.main()
