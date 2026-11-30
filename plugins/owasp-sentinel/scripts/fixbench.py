#!/usr/bin/env python3
"""Isolated fix workbench: fixes are written in a detached git worktree and delivered as patches (stdlib only).

Subcommands:
  start       Create a detached worktree from HEAD under .owasp-sentinel/worktrees/<session>.
  checkpoint  Snapshot the worktree changes of one fix group as an internal commit and write its patch.
              Checkpointing the last group again replaces it (used for the single revision round); if the
              revision leaves no net change, the group is withdrawn as if reverted.
  revert      Drop the last checkpoint if it belongs to the given group (rejected patch).
  apply       Apply the cumulative patch (patches/all.patch) to the user's working tree, or change nothing
              on conflict. Works after discard too, from the kept patch.
  discard     Remove the worktree; patches are kept.
  status      Print the session state.

Internal commits are detached (never on a branch), use a fixed identity and are never pushed. Every git
call runs with an empty hooks folder and without optional locks, so no repository hook fires and the
user's branches and index are never touched.
"""

import argparse
import json
import re
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from findings import STATE_DIR, FindingsError, ensure_ignored, now_iso, write_text  # noqa: E402

IDENTITY = ["-c", "user.name=owasp-sentinel", "-c", "user.email=owasp-sentinel@localhost", "-c", "commit.gpgsign=false"]
GROUP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CONFLICT = re.compile(r"^error: (?:patch failed: (.+):\d+|(.+): (?:patch does not apply|does not exist in index|already exists in working directory|does not match index))$")


def _git(cwd, *args, check=True, hooks):
    cmd = ["git", "-C", str(cwd), "-c", f"core.hooksPath={Path(hooks).as_posix()}"]
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    proc = subprocess.run(cmd + list(args), capture_output=True, env=env)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip() or f"exit code {proc.returncode}"
        raise FindingsError(f"git {' '.join(args)} failed: {detail}")
    return proc


def _out(proc):
    return proc.stdout.decode("utf-8", "replace").strip()


class Bench:
    def __init__(self, repo):
        proc = _git(repo, "rev-parse", "--show-toplevel", check=False, hooks=Path(repo) / STATE_DIR / "fixbench-hooks")
        if proc.returncode != 0:
            raise FindingsError(f"{repo} is not a git repository")
        self.root = Path(_out(proc)).resolve()
        self.state_dir = self.root / STATE_DIR
        self.state_path = self.state_dir / "fixbench.json"
        self.patches = self.state_dir / "patches"
        self.hooks = self.state_dir / "fixbench-hooks"

    def git(self, cwd, *args, check=True):
        """Every git call runs with the empty hooks folder."""
        return _git(cwd, *args, check=check, hooks=self.no_hooks())

    # --- state ---------------------------------------------------------------
    def load(self):
        if not self.state_path.exists():
            return None
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def save(self, state):
        write_text(self.state_path, json.dumps(state, indent=2) + "\n")

    def active(self):
        state = self.load()
        if not state or state.get("status") != "active":
            raise FindingsError("no active fixbench session; run 'fixbench.py start' first")
        return state

    def write_patch(self, name, data):
        """Patches are written as raw bytes so line endings survive on Windows."""
        path = self.patches / f"{name}.patch"
        path.parent.mkdir(parents=True, exist_ok=True)
        ensure_ignored(path)
        path.write_bytes(data)
        return path

    def no_hooks(self):
        """An empty hooks folder so git runs none of the repository's hooks."""
        self.hooks.mkdir(parents=True, exist_ok=True)
        ensure_ignored(self.hooks / "x")
        return self.hooks

    # --- commands ------------------------------------------------------------
    def start(self):
        state = self.load()
        if state and state.get("status") == "active":
            raise FindingsError(
                f"fixbench session {state['session']} is already active; "
                "run 'fixbench.py apply' and/or 'fixbench.py discard' before starting a new one")
        head = self.git(self.root, "rev-parse", "--verify", "-q", "HEAD^{commit}", check=False)
        if head.returncode != 0:
            raise FindingsError("the repository has no commit yet; a worktree needs a commit to start from")
        base = _out(head)
        dirty = bool(_out(self.git(self.root, "--no-optional-locks", "status", "--porcelain")))
        session = "fb-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + os.urandom(2).hex()
        path = self.state_dir / "worktrees" / session
        ensure_ignored(path)  # the state folder must ignore itself before the worktree appears in it
        self.git(self.root, "worktree", "add", "--detach", str(path), base)
        state = {
            "session": session, "status": "active", "path": str(path.resolve()), "base": base,
            "createdAt": now_iso(), "dirtyMainTree": dirty, "groups": [],
        }
        self.save(state)
        warning = ("the working tree has uncommitted changes; patches are based on HEAD and may conflict "
                   "with them when applied") if dirty else None
        return {"session": session, "path": state["path"], "base": base, "dirtyMainTree": dirty, "warning": warning}

    def _refresh_all(self, state):
        head = state["groups"][-1]["commit"] if state["groups"] else state["base"]
        diff = self.git(self.root, "diff", "--binary", state["base"], head).stdout
        return self.write_patch("all", diff)

    def checkpoint(self, group):
        if not GROUP_NAME.match(group) or group == "all":
            raise FindingsError(f"invalid group name: {group!r}")
        state = self.active()
        wt = Path(state["path"])
        groups = state["groups"]
        if any(g["group"] == group for g in groups[:-1]):
            raise FindingsError(f"group {group} was checkpointed before another group; it cannot be changed now")
        amend = bool(groups) and groups[-1]["group"] == group
        self.git(wt, "add", "-A")
        if self.git(wt, "diff", "--cached", "--quiet", check=False).returncode == 0:
            raise FindingsError(f"no changes in the worktree to checkpoint for {group}")
        head = _out(self.git(wt, "rev-parse", "HEAD"))
        parent = groups[-1]["parent"] if amend else head
        if amend and self.git(wt, "diff", "--cached", "--quiet", parent, check=False).returncode == 0:
            return dict(self.revert(group), withdrawn=True)  # the revision undid the whole fix
        if amend:
            self.git(wt, "reset", "--soft", parent)
        try:
            self.git(wt, *IDENTITY, "commit", "--no-verify", "-q", "-m", f"owasp-sentinel fix {group}")
        except FindingsError:
            if amend:
                self.git(wt, "reset", "--soft", head)
            raise
        commit = _out(self.git(wt, "rev-parse", "HEAD"))
        patch = self.write_patch(group, self.git(self.root, "diff", "--binary", parent, commit).stdout)
        entry = {"group": group, "commit": commit, "parent": parent, "patch": str(patch.resolve()), "at": now_iso()}
        if amend:
            groups[-1] = entry
        else:
            groups.append(entry)
        all_patch = self._refresh_all(state)
        self.save(state)
        files = _out(self.git(self.root, "diff", "--name-only", parent, commit)).splitlines()
        return dict(entry, amended=amend, files=files, all=str(all_patch.resolve()))

    def revert(self, group):
        state = self.active()
        groups = state["groups"]
        if not groups:
            raise FindingsError("no checkpoint to revert")
        if groups[-1]["group"] != group:
            raise FindingsError(f"only the last checkpoint can be reverted; it is {groups[-1]['group']}, not {group}")
        last = groups.pop()
        wt = Path(state["path"])
        self.git(wt, "reset", "--hard", "-q", last["parent"])
        self.git(wt, "clean", "-fdq")
        Path(last["patch"]).unlink(missing_ok=True)
        self._refresh_all(state)
        self.save(state)
        return {"reverted": group, "withdrawn": False, "head": last["parent"], "groups": [g["group"] for g in groups]}

    def apply(self):
        state = self.load()
        if not state or not state.get("groups"):
            raise FindingsError("nothing to apply; no group was checkpointed")
        patch = self.patches / "all.patch"
        if not patch.exists():
            raise FindingsError(f"{patch} is missing; nothing to apply")
        files = [line.split("\t")[-1] for line in _out(self.git(self.root, "apply", "--numstat", str(patch))).splitlines() if line]
        check = self.git(self.root, "apply", "--check", str(patch), check=False)
        if check.returncode != 0:
            return {"applied": False, "conflicts": _conflicts(check.stderr) or files, "files": [],
                    "message": "the patch does not apply cleanly; nothing was changed",
                    "hint": ("to merge it by hand, run: git apply --3way \"" + str(patch.resolve()) + "\" "
                             "(this DOES modify and stage your files and may leave conflict markers to resolve)")}, 1
        self.git(self.root, "apply", str(patch))
        state["applied"] = {"at": now_iso(), "method": "plain", "files": files}
        self.save(state)
        return {"applied": True, "method": "plain", "files": files, "conflicts": []}, 0

    def discard(self):
        state = self.load()
        if not state or state.get("status") != "active":
            raise FindingsError("no active fixbench session to discard")
        if Path(state["path"]).exists():
            self.git(self.root, "worktree", "remove", "--force", state["path"])
        self.git(self.root, "worktree", "prune")
        state["status"] = "closed"
        state["closedAt"] = now_iso()
        self.save(state)
        return {"session": state["session"], "status": "closed", "patches": str(self.patches.resolve())}


def _conflicts(stderr):
    found = []
    for line in stderr.decode("utf-8", "replace").splitlines():
        m = CONFLICT.match(line.strip())
        if m:
            path = m.group(1) or m.group(2)
            if path not in found:
                found.append(path)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fixbench.py", description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("start")
    p = sub.add_parser("checkpoint")
    p.add_argument("--group", required=True)
    p = sub.add_parser("revert")
    p.add_argument("--group", required=True)
    sub.add_parser("apply")
    sub.add_parser("discard")
    sub.add_parser("status")
    args = parser.parse_args(argv)

    code = 0
    try:
        bench = Bench(args.repo)
        if args.cmd == "start":
            result = bench.start()
        elif args.cmd == "checkpoint":
            result = bench.checkpoint(args.group)
        elif args.cmd == "revert":
            result = bench.revert(args.group)
        elif args.cmd == "apply":
            result, code = bench.apply()
        elif args.cmd == "discard":
            result = bench.discard()
        else:
            result = bench.load()
            if result is None:
                raise FindingsError("no fixbench session")
    except (FindingsError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
