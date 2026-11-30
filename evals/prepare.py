#!/usr/bin/env python3
"""Copy an evaluation fixture (without its answer key) into a fresh git repo ready to scan (stdlib only)."""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

EVALS = Path(__file__).resolve().parent
FIXTURES = EVALS / "fixtures"
KEY = "expected.json"
GIT_IDENTITY = ["-c", "user.name=owasp-sentinel-eval", "-c", "user.email=eval@owasp-sentinel.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=.git/no-hooks"]


def git(dest, *args):
    subprocess.run(["git", *GIT_IDENTITY, *args], cwd=dest, check=True, capture_output=True, text=True)


def prepare(fixture, dest):
    shutil.copytree(fixture, dest, ignore=lambda d, names: [KEY] if Path(d) == fixture else [], dirs_exist_ok=True)
    git(dest, "init", "-q", "-b", "main")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "--no-verify", "-m", "fixture")


def next_steps(name, dest):
    findings = dest / ".owasp-sentinel" / "findings.json"
    score = ["python", str(EVALS / "score.py"), "--expected", str(FIXTURES / name / KEY),
             "--findings", str(findings), "--json", str(dest / "score.json")]
    quoted = " ".join(f'"{a}"' if " " in a else a for a in score)
    return "\n".join([
        f"Fixture '{name}' is ready at {dest} (answer key left out, 1 commit on main).",
        "",
        "Next steps:",
        f"  1. Open Claude Code in {dest}",
        "  2. Install the plugin:",
        "       /plugin marketplace add CesarReyesBarrientos/owasp-sentinel",
        "       /plugin install owasp-sentinel@owasp-sentinel",
        "  3. Run a full scan without prompts:",
        "       /owasp-sentinel:owasp-scan --yes",
        "  4. Score it:",
        f"       {quoted}",
    ])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, help="fixture name under evals/fixtures/, e.g. vuln-shop")
    parser.add_argument("--dest", required=True, help="new or empty folder outside this repository")
    args = parser.parse_args(argv)
    fixture = FIXTURES / args.fixture
    if not args.fixture or not (fixture / KEY).is_file():
        known = ", ".join(sorted(p.name for p in FIXTURES.iterdir() if (p / KEY).is_file()))
        print(f"error: unknown fixture '{args.fixture}' (known: {known})", file=sys.stderr)
        return 2
    dest = Path(args.dest).expanduser().resolve()
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        print(f"error: {dest} exists and is not empty; choose a new or empty folder", file=sys.stderr)
        return 2
    if shutil.which("git") is None:
        print("error: git is required", file=sys.stderr)
        return 2
    try:
        prepare(fixture, dest)
    except subprocess.CalledProcessError as exc:
        print(f"error: {' '.join(exc.cmd)} failed: {(exc.stderr or '').strip()}", file=sys.stderr)
        return 1
    print(next_steps(args.fixture, dest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
