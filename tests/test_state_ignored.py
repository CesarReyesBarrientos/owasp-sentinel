import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins" / "owasp-sentinel" / "scripts"))

import findings as fx  # noqa: E402
from test_findings import NOW, raw  # noqa: E402


def run_cli(cwd, *args):
    out, err = io.StringIO(), io.StringIO()
    old = Path.cwd()
    try:
        import os
        os.chdir(cwd)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fx.main(list(args))
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def init_repo(path):
    git(path, "init", "-q", "-b", "main")
    (path / "app.js").write_text("console.log(1)\n", encoding="utf-8")
    git(path, "add", "app.js")
    git(path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")


class StateDirIgnoredTests(unittest.TestCase):
    def test_every_writer_creates_a_self_ignoring_state_dir(self):
        cases = {
            "set-language": ["set-language", "es"],
            "stamp": ["--now", NOW, "stamp", "--scope", "full"],
            "report": ["report"],
        }
        for name, args in cases.items():
            with self.subTest(command=name), tempfile.TemporaryDirectory() as tmp:
                code, _, err = run_cli(tmp, *args)
                self.assertEqual(code, 0, err)
                self.assertEqual((Path(tmp) / ".owasp-sentinel" / ".gitignore").read_text(encoding="utf-8"), "*\n")

    def test_merge_and_tally_outputs_are_covered(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / ".owasp-sentinel"
            state.mkdir()
            (state / "raw.json").write_text(json.dumps([raw("A05-P001")]), encoding="utf-8")
            vote = {"id": "A05-P001", "verdict": "confirmed", "evidence": "src/a.js:10", "reason": "x"}
            (state / "votes.json").write_text(json.dumps([dict(vote, lens="reachability"), dict(vote, lens="defenses")]), encoding="utf-8")
            code, _, err = run_cli(tmp, "tally", "--raw", ".owasp-sentinel/raw.json", "--votes", ".owasp-sentinel/votes.json",
                                   "--out", ".owasp-sentinel/verified.json")
            self.assertEqual(code, 0, err)
            self.assertTrue((state / ".gitignore").exists())
            (state / ".gitignore").unlink()
            code, _, err = run_cli(tmp, "--now", NOW, "merge", "--input", ".owasp-sentinel/verified.json")
            self.assertEqual(code, 0, err)
            self.assertTrue((state / ".gitignore").exists())

    def test_existing_ignore_file_is_left_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / ".owasp-sentinel"
            state.mkdir()
            (state / ".gitignore").write_text("# custom\n*\n", encoding="utf-8")
            run_cli(tmp, "set-language", "en")
            self.assertEqual((state / ".gitignore").read_text(encoding="utf-8"), "# custom\n*\n")

    def test_paths_outside_the_state_dir_get_no_ignore_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = run_cli(tmp, "set-language", "en", "--state", "custom/state.json")
            self.assertEqual(code, 0)
            self.assertFalse((Path(tmp) / "custom" / ".gitignore").exists())

    def test_git_sees_a_clean_tree_after_a_full_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            init_repo(repo)
            run_cli(tmp, "--now", NOW, "stamp", "--scope", "full")
            run_cli(tmp, "report", "--sarif", ".owasp-sentinel/report.sarif")
            (repo / ".owasp-sentinel" / "raw").mkdir()
            (repo / ".owasp-sentinel" / "raw" / "A05.json").write_text("[]", encoding="utf-8")
            self.assertEqual(git(repo, "status", "--porcelain").stdout, "")
            self.assertEqual(git(repo, "check-ignore", "-q", ".owasp-sentinel/raw/A05.json").returncode, 0)
            self.assertEqual(git(repo, "add", "-A").returncode, 0)
            self.assertEqual(git(repo, "diff", "--cached", "--name-only").stdout, "")

    def test_stamp_reports_state_files_already_tracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            init_repo(repo)
            (repo / ".owasp-sentinel").mkdir()
            (repo / ".owasp-sentinel" / "report.md").write_text("old", encoding="utf-8")
            git(repo, "add", "-f", ".owasp-sentinel/report.md")
            git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "oops")
            state = fx.stamp({}, tmp, "full", now=NOW)
            self.assertEqual(state["revision"]["trackedStateFiles"], [".owasp-sentinel/report.md"])

    def test_stamp_reports_nothing_tracked_on_clean_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(Path(tmp))
            self.assertEqual(fx.stamp({}, tmp, "full", now=NOW)["revision"]["trackedStateFiles"], [])


if __name__ == "__main__":
    unittest.main()
