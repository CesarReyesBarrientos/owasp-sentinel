#!/usr/bin/env python3
"""Scan memory for owasp-sentinel: incremental re-scans and reusable verification decisions (stdlib only).

Subcommands:
  plan    Compare current file hashes with memory; say whether the next scan can be incremental.
  filter  Split raw findings into the ones that still need a vote and the ones memory already decided.
  carry   Copy previous findings and rejections in unchanged files into the new findings.json.
  record  Store this scan's decisions, file hashes, revision and versions in memory.json.
  forget  Delete memory.json.
  facts   Store (--set) or return (--get) recon security facts, dropping the ones whose files changed.

memory.json lives in .owasp-sentinel/ (self-ignored) and survives re-scans. Decisions are keyed by a
fingerprint of the code around a finding, never by the model's wording, and never hold secret values.
Memory only saves work: it never changes what a fresh full scan would conclude for the current code.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from findings import ACTIVE, CATEGORIES, PLUGIN_JSON, STATE_DIR, load_store, now_iso, write_text  # noqa: E402
from ignore_rules import IGNORE_FILE, is_ignored, load_ignore, parse_ignore  # noqa: E402,F401

SCHEMA_VERSION = 1
# Bump whenever scanner, verifier or tally rules change: every stored decision is then invalidated.
POLICY_VERSION = "1"
MAX_DECISIONS = 5000
WINDOW = 3
# Safety net for cross-file effects only a full scan sees (e.g. a guard added in another file).
MAX_INCREMENTAL_SCANS = 5
MAX_DAYS_WITHOUT_FULL = 30
VERDICTS = {"confirmed", "latent", "rejected"}
REUSABLE = ACTIVE | {"accepted-risk"}
CLOSED = {"fixed", "resolved-by"}
WALK_SKIP = {".git", STATE_DIR, "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
UNREAD = b"<unread>"


class ScanMemoryError(Exception):
    pass


def plugin_version():
    try:
        return json.loads(PLUGIN_JSON.read_text(encoding="utf-8")).get("version")
    except (OSError, json.JSONDecodeError):
        return None


def _major_minor(version):
    return ".".join(str(version or "").split(".")[:2])


def norm_path(file):
    file = str(file or "").replace("\\", "/")
    while file.startswith("./"):
        file = file[2:]
    return file


def _inside(repo, rel):
    """Resolve rel under repo; None when it escapes the repository or is a symlink."""
    root = Path(repo).resolve()
    full = Path(repo) / rel
    try:
        if full.is_symlink():
            return None
        resolved = full.resolve()
    except (OSError, RuntimeError):
        return None
    if resolved != root and root not in resolved.parents:
        return None
    return full


def _unreadable(rel):
    return Path(rel).name.startswith(".env")


def list_files(repo):
    """Tracked plus untracked-not-ignored files (git), or a filtered walk outside git."""
    try:
        proc = subprocess.run(["git", "-C", str(repo), "ls-files", "-co", "--exclude-standard", "-z"],
                              capture_output=True, timeout=120)
        if proc.returncode == 0:
            return sorted({f for f in proc.stdout.decode("utf-8", errors="replace").split("\0") if f})
    except (OSError, subprocess.SubprocessError):
        pass
    root, out = Path(repo), []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in WALK_SKIP]
        out += [(Path(dirpath) / n).relative_to(root).as_posix() for n in filenames]
    return sorted(out)


def _file_hash(repo, rel):
    full = _inside(repo, rel)
    if full is None or not full.is_file():
        return None
    try:
        return hashlib.sha256(full.read_bytes()).hexdigest()
    except OSError:
        return None


def current_hashes(repo):
    """sha256 of every scannable file; .env*, symlinks, state files and ignored globs are left out."""
    rules = load_ignore(repo)
    hashes = {}
    for rel in list_files(repo):
        rel = norm_path(rel)
        if rel.split("/")[0] == STATE_DIR or _unreadable(rel) or is_ignored(rel, rules):
            continue
        digest = _file_hash(repo, rel)
        if digest:
            hashes[rel] = digest
    return hashes


def fingerprint(finding, repo):
    """sha256 of category + path + the stripped lines [line-3, line+3]; None when the code is gone."""
    loc = finding.get("location") or {}
    rel = norm_path(loc.get("file"))
    if not rel or Path(rel).is_absolute():
        return None
    full = _inside(repo, rel)
    if full is None or not full.is_file():
        return None
    if _unreadable(rel):
        content = UNREAD
    else:
        try:
            data = full.read_bytes()
        except OSError:
            return None
        line = loc.get("line")
        if isinstance(line, int) and not isinstance(line, bool) and line > 0:
            lines = data.decode("utf-8", errors="replace").splitlines()
            if line > len(lines):
                return None
            window = lines[max(0, line - 1 - WINDOW):line + WINDOW]
            content = "\n".join(s.strip() for s in window).encode("utf-8")
        else:
            content = hashlib.sha256(data).hexdigest().encode("ascii")
    h = hashlib.sha256()
    h.update(f"{finding.get('category', '')}\n{rel}\n".encode("utf-8"))
    h.update(content)
    return h.hexdigest()


def _key(finding, repo):
    fp = fingerprint(finding, repo) if isinstance(finding, dict) else None
    return (fp, finding.get("category")) if fp else None


def default_memory(repo):
    return Path(repo) / STATE_DIR / "memory.json"


def _is_str_map(value):
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def _parse_time(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def _decision_problem(i, d):
    if not isinstance(d, dict):
        return f"decision {i} is not an object"
    for key in ("fingerprint", "category", "file"):
        if not isinstance(d.get(key), str) or not d[key]:
            return f"decision {i} has no {key}"
    if d.get("verdict") not in VERDICTS:
        return f"decision {i} has an unknown verdict"
    if not isinstance(d.get("location", {}), dict) or not isinstance(d.get("at", ""), str):
        return f"decision {i} has a malformed location or date"
    if d["verdict"] != "rejected" and not (isinstance(d.get("finding"), dict) and isinstance(d["finding"].get("id"), str)):
        return f"decision {i} has no kept finding"
    return None


def validate_memory(memory):
    """Return what is wrong with a loaded memory.json, or None when every field has the expected type."""
    if not isinstance(memory, dict):
        return "not a JSON object"
    if "fileHashes" in memory and not _is_str_map(memory["fileHashes"]):
        return "fileHashes must map paths to sha256 strings"
    cats = memory.get("categories", [])
    if not isinstance(cats, list) or not all(isinstance(c, str) for c in cats):
        return "categories must be a list of category ids"
    scans = memory.get("incrementalScans", 0)
    if not isinstance(scans, int) or isinstance(scans, bool) or scans < 0:
        return "incrementalScans must be a non-negative integer"
    if "lastFullScanAt" in memory and _parse_time(memory["lastFullScanAt"]) is None:
        return "lastFullScanAt must be an ISO date with a timezone"
    decisions = memory.get("decisions", [])
    if not isinstance(decisions, list):
        return "decisions must be a list"
    for i, d in enumerate(decisions):
        problem = _decision_problem(i, d)
        if problem:
            return problem
    facts = memory.get("facts", {})
    if not isinstance(facts, dict) or not isinstance(facts.get("items", []), list):
        return "facts must be an object with an items list"
    for i, item in enumerate(facts.get("items", [])):
        hashes = item.get("fileHashes", {}) if isinstance(item, dict) else None
        if not isinstance(hashes, dict) or not isinstance(item.get("files", []), list) or not all(
                isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in hashes.items()):
            return f"fact {i} is malformed"
    return None


def read_memory(path):
    """Return (memory, problem): (None, None) when absent, (None, why) when unreadable or invalid."""
    p = Path(path)
    if not p.exists():
        return None, None
    try:
        memory = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "not valid JSON"
    problem = validate_memory(memory)
    return (None, problem) if problem else (memory, None)


def load_memory(path):
    return read_memory(path)[0]


def save_memory(path, memory):
    write_text(path, json.dumps(memory, indent=2, ensure_ascii=False) + "\n")


def _git_head(repo):
    try:
        r = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def full_reason(memory, full=False, categories=None, now=None, problem=None):
    """Why the next scan must be full, or None when memory can be reused."""
    if full:
        return "--full requested"
    if problem:
        return f"memory invalid: {problem}"
    if not memory or "fileHashes" not in memory:
        return "no memory from a previous scan"
    if memory.get("schemaVersion") != SCHEMA_VERSION:
        return f"memory schema version changed ({memory.get('schemaVersion')} -> {SCHEMA_VERSION})"
    if memory.get("policyVersion") != POLICY_VERSION:
        return f"scan policy version changed ({memory.get('policyVersion')} -> {POLICY_VERSION})"
    current = plugin_version()
    if _major_minor(memory.get("pluginVersion")) != _major_minor(current):
        return f"plugin version changed ({memory.get('pluginVersion')} -> {current})"
    missing = [c for c in (categories or []) if c not in memory.get("categories", list(CATEGORIES))]
    if missing:
        return f"categories not covered by memory: {', '.join(missing)}"
    if memory.get("incrementalScans", 0) >= MAX_INCREMENTAL_SCANS:
        return f"{memory['incrementalScans']} incremental scans since the last full scan (limit {MAX_INCREMENTAL_SCANS})"
    last = _parse_time(memory.get("lastFullScanAt"))
    if last is None:
        return "no full scan recorded in memory"
    age = (_parse_time(now_iso(now)) - last).days
    if age >= MAX_DAYS_WITHOUT_FULL:
        return f"last full scan was {age} days ago (limit {MAX_DAYS_WITHOUT_FULL} days)"
    return None


def diff_hashes(old, new):
    changed = sorted(p for p in new if p in old and old[p] != new[p])
    added = sorted(p for p in new if p not in old)
    deleted = sorted(p for p in old if p not in new)
    unchanged = {p for p in new if old.get(p) == new[p]}
    return changed, added, deleted, unchanged


def plan(repo, memory, full=False, categories=None, now=None, problem=None):
    """Scan plan; `hashes` is the snapshot that filter, carry and record reuse (kept out of stdout)."""
    current = current_hashes(repo)
    reason = full_reason(memory, full, categories, now, problem)
    old = (memory or {}).get("fileHashes") or {}
    if reason is None and not old and current:
        reason = "memory has no file hashes"
    changed, added, deleted, unchanged = diff_hashes(old, current) if old else ([], [], [], set())
    incremental = reason is None
    if incremental:
        n = len(changed) + len(added) + len(deleted)
        reason = "nothing changed" if not n else f"{n} file(s) changed, added or deleted"
    return {
        "incremental": incremental, "reason": reason, "previousRevision": (memory or {}).get("revision"),
        "changed": changed, "added": added, "deleted": deleted, "unchanged": len(unchanged), "total": len(current),
        "hashes": current,
    }


def _snapshot(repo, plan_data):
    """File hashes taken by `plan`; rehash only when the plan file has none."""
    hashes = (plan_data or {}).get("hashes")
    return hashes if _is_str_map(hashes) else current_hashes(repo)


def _unchanged_files(repo, memory, plan_data):
    """Files whose content at plan time equals the last recorded scan; empty for a full scan."""
    if not plan_data or not plan_data.get("incremental") or not memory:
        return set()
    _, _, _, unchanged = diff_hashes(memory.get("fileHashes") or {}, _snapshot(repo, plan_data))
    return unchanged


def _read_findings(paths, key="findings"):
    items = []
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        items += data.get(key, []) if isinstance(data, dict) else data
    return items


def filter_raw(repo, memory, raw, plan_data=None):
    """Return (needed, reused, carried): only confirmed/latent decisions in unchanged files skip the vote.

    Every other raw finding is voted, including ones rejected before: their code, or code they depend on, may have
    changed. Kept matches are restored by `carry`; `reused` stays empty and only keeps the flow's file shape.
    """
    reused = {"confirmed": [], "rejected": []}
    if plan_data is None:
        plan_data = plan(repo, memory)
    if memory is None or not plan_data.get("incremental"):
        return list(raw), reused, 0
    unchanged = _unchanged_files(repo, memory, plan_data)
    pool = {}
    for d in memory.get("decisions", []):
        if d["verdict"] in ("confirmed", "latent") and d["file"] in unchanged:
            pool.setdefault((d["fingerprint"], d["category"]), []).append(d)
    needed, carried, aliases = [], 0, {}
    for f in raw:
        in_unchanged = norm_path((f.get("location") or {}).get("file")) in unchanged
        matches = pool.get(_key(f, repo)) if in_unchanged else None
        if not matches:
            needed.append(f)
            continue
        carried += 1
        aliases[f.get("id")] = matches.pop(0)["finding"]["id"]
    for f in needed:
        if f.get("related"):
            f["related"] = [dict(r, id=aliases.get(r.get("id"), r.get("id"))) for r in f["related"]]
    return needed, reused, carried


def carry(repo, memory, plan_data, previous, store, now=None, voted=()):
    """Copy previous findings and rejections in unchanged files; returns counts.

    Skips what was voted again this run (`voted`, by fingerprint) and files whose content changed after `plan`.
    """
    now = now_iso(now)
    unchanged = _unchanged_files(repo, memory, plan_data)
    snapshot = _snapshot(repo, plan_data) if unchanged else {}
    voted_keys = {k for k in (_key(f, repo) for f in voted) if k}
    stable, moved = {}, set()

    def still_unchanged(rel):
        if rel not in unchanged:
            return False
        if rel not in stable:
            stable[rel] = _file_hash(repo, rel) == snapshot.get(rel)
            if not stable[rel]:
                moved.add(rel)
        return stable[rel]

    existing = {f["id"] for f in store["findings"]}
    carried = skipped = 0
    for f in previous.get("findings", []):
        if not still_unchanged(norm_path((f.get("location") or {}).get("file"))):
            continue
        key = _key(f, repo)
        if key is None or key in voted_keys:
            continue
        if f["id"] in existing:
            skipped += 1
            continue
        store["findings"].append(json.loads(json.dumps(f)))
        existing.add(f["id"])
        carried += 1
    rejected = 0
    for d in (memory or {}).get("decisions", []) if unchanged else []:
        if d["verdict"] != "rejected" or not still_unchanged(d["file"]):
            continue
        if (d["fingerprint"], d["category"]) in voted_keys or fingerprint(d, repo) != d["fingerprint"]:
            continue
        store["rejected"].append({"id": d.get("id", ""), "reason": f"reused: {d.get('reason', '')}".strip(), "at": now})
        rejected += 1
    return {"carried": carried, "carriedRejected": rejected, "skippedIdCollision": skipped,
            "changedDuringScan": sorted(moved)}


def _decision(finding, fp, verdict, now, reason=None):
    loc = finding.get("location") or {}
    d = {"fingerprint": fp, "category": finding.get("category"), "file": norm_path(loc.get("file")),
         "location": {"file": norm_path(loc.get("file")), "line": loc.get("line")}, "id": finding.get("id"),
         "verdict": verdict, "at": now}
    if reason is not None:
        d["reason"] = reason
    if verdict in ("confirmed", "latent"):
        d["finding"] = json.loads(json.dumps(finding))
    return d


def record(repo, memory, store, raw, rejected, categories=None, now=None, plan_data=None):
    """Return the updated memory: this scan's decisions win, stale ones are dropped, hashes refreshed.

    The plan says whether the scan was incremental; without one, the first scan counts as full, later ones as
    incremental. Files rescanned this run (every covered category on a full scan) keep only this run's decisions.
    """
    now = now_iso(now)
    memory = dict(memory or {})
    incremental = bool(plan_data.get("incremental")) if plan_data else bool(memory.get("fileHashes"))
    rescanned = set((plan_data or {}).get("changed", [])) | set((plan_data or {}).get("added", []))
    covered = set(categories or CATEGORIES)
    if memory.get("policyVersion") not in (None, POLICY_VERSION) or memory.get("schemaVersion") not in (None, SCHEMA_VERSION):
        memory["decisions"] = []
    new = []
    for f in store.get("findings", []):
        if f.get("status") not in REUSABLE:
            continue
        fp = fingerprint(f, repo)
        if fp:
            new.append(_decision(f, fp, "latent" if f.get("latent") else "confirmed", now))
    raw_by_id = {f.get("id"): f for f in raw}
    for r in rejected:
        f = raw_by_id.get(r.get("id"))
        fp = fingerprint(f, repo) if f else None
        if fp:
            reason = r.get("reason", "")
            new.append(_decision(f, fp, "rejected", now, reason[len("reused: "):] if reason.startswith("reused: ") else reason))
    closed = {f["id"] for f in store.get("findings", []) if f.get("status") in CLOSED}
    fresh = {(d["fingerprint"], d["category"]) for d in new}
    kept = []
    for d in memory.get("decisions", []):
        if (d.get("fingerprint"), d.get("category")) in fresh:
            continue
        if d.get("verdict") != "rejected" and (d.get("finding") or {}).get("id") in closed:
            continue
        if plan_data and (d.get("file") in rescanned if incremental else d.get("category") in covered):
            continue
        if fingerprint(d, repo) == d.get("fingerprint"):
            kept.append(d)
    decisions, taken = [], set()
    for d in sorted(kept + new, key=lambda d: d.get("at") or "", reverse=True):
        fid = (d.get("finding") or {}).get("id")
        if fid in taken:
            continue
        if fid:
            taken.add(fid)
        decisions.append(d)
    memory.update({
        "schemaVersion": SCHEMA_VERSION, "policyVersion": POLICY_VERSION, "pluginVersion": plugin_version(),
        "revision": _git_head(repo), "updatedAt": now, "categories": sorted(categories or CATEGORIES),
        "fileHashes": _snapshot(repo, plan_data), "decisions": decisions[:MAX_DECISIONS][::-1],
        "incrementalScans": memory.get("incrementalScans", 0) + 1 if incremental else 0,
        "lastFullScanAt": memory.get("lastFullScanAt") if incremental else now,
    })
    return memory


def set_facts(repo, memory, facts):
    """Store recon facts with the current hash of every file they cite."""
    memory = dict(memory or {"schemaVersion": SCHEMA_VERSION})
    hashes = current_hashes(repo)
    items = []
    for item in facts.get("items", []):
        files = [norm_path(p) for p in item.get("files", [])]
        items.append({"fact": item.get("fact", ""), "files": files, "fileHashes": {p: hashes.get(p) for p in files}})
    memory["facts"] = {"summary": facts.get("summary", ""), "items": items}
    return memory


def get_facts(repo, memory):
    """Split stored facts into still-valid items and stale ones whose files changed."""
    facts = (memory or {}).get("facts") or {"summary": "", "items": []}
    hashes = current_hashes(repo)
    valid, stale = [], []
    for item in facts.get("items", []):
        ok = all(hashes.get(p) is not None and hashes.get(p) == h for p, h in (item.get("fileHashes") or {}).items())
        (valid if ok else stale).append({"fact": item.get("fact", ""), "files": item.get("files", [])})
    return {"summary": facts.get("summary", ""), "items": valid, "stale": stale}


def _json_out(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _read_plan(path):
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", default=".")
    common.add_argument("--memory", help="memory file (default: <repo>/.owasp-sentinel/memory.json)")
    common.add_argument("--now", help="override timestamp (tests)")
    parser = argparse.ArgumentParser(prog="memory.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", parents=[common])
    p.add_argument("--full", action="store_true", help="ignore memory and scan everything")
    p.add_argument("--categories", help="comma-separated categories requested for this scan")
    p.add_argument("--out", help="also write the plan, with its file-hash snapshot, to this file (e.g. .owasp-sentinel/scan-plan.json)")
    p = sub.add_parser("filter", parents=[common])
    p.add_argument("--raw", nargs="+", required=True)
    p.add_argument("--plan", help="plan file from `plan --out`; a full plan sends everything to the vote")
    p.add_argument("--out-needed", required=True)
    p.add_argument("--out-reused", required=True)
    p = sub.add_parser("carry", parents=[common])
    p.add_argument("--previous", required=True, help="findings.json of the previous scan (from the archive)")
    p.add_argument("--findings", required=True, help="findings.json of this scan")
    p.add_argument("--plan", required=True)
    p.add_argument("--needed", nargs="*", default=[], help="needed.json from filter: findings voted again this run")
    p.add_argument("--reused", nargs="*", default=[], help="reused.json from filter")
    p = sub.add_parser("record", parents=[common])
    p.add_argument("--findings", required=True)
    p.add_argument("--raw", nargs="*", default=[])
    p.add_argument("--verified", nargs="*", default=[], help="verified.json and reused.json (their rejected lists)")
    p.add_argument("--categories", help="comma-separated categories this scan covered (default: all)")
    p.add_argument("--plan", help="plan file of this scan: its mode and file-hash snapshot are recorded")
    sub.add_parser("forget", parents=[common])
    p = sub.add_parser("facts", parents=[common])
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--set", dest="set_path", help="JSON file {summary, items: [{fact, files}]}")
    group.add_argument("--get", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo)
    mem_path = Path(args.memory) if args.memory else default_memory(repo)
    cats = [c.strip() for c in args.categories.split(",") if c.strip()] if getattr(args, "categories", None) else None
    try:
        memory, problem = read_memory(mem_path)
        if args.cmd == "plan":
            result = plan(repo, memory, args.full, cats, now=args.now, problem=problem)
            if args.out:
                write_text(args.out, json.dumps(result, indent=2) + "\n")
            _json_out({k: v for k, v in result.items() if k != "hashes"})
        elif args.cmd == "filter":
            plan_data = _read_plan(args.plan) or plan(repo, memory, now=args.now, problem=problem)
            needed, reused, carried = filter_raw(repo, memory, _read_findings(args.raw), plan_data)
            write_text(args.out_needed, json.dumps({"findings": needed}, indent=2, ensure_ascii=False) + "\n")
            write_text(args.out_reused, json.dumps(reused, indent=2, ensure_ascii=False) + "\n")
            _json_out({"needed": len(needed), "reusedConfirmed": len(reused["confirmed"]),
                       "reusedRejected": len(reused["rejected"]), "carried": carried})
        elif args.cmd == "carry":
            plan_data = _read_plan(args.plan)
            previous = load_store(args.previous)
            store = load_store(args.findings)
            voted = _read_findings(args.needed) + _read_findings(args.reused, key="confirmed")
            counts = carry(repo, memory, plan_data, previous, store, now=args.now, voted=voted)
            store["generatedAt"] = now_iso(args.now)
            write_text(args.findings, json.dumps(store, indent=2, ensure_ascii=False) + "\n")
            _json_out(counts)
        elif args.cmd == "record":
            store = load_store(args.findings)
            rejected = _read_findings(args.verified, key="rejected")
            memory = record(repo, memory, store, _read_findings(args.raw), rejected, cats, now=args.now,
                            plan_data=_read_plan(args.plan))
            save_memory(mem_path, memory)
            _json_out({"decisions": len(memory["decisions"]), "files": len(memory["fileHashes"]),
                       "revision": memory["revision"], "incrementalScans": memory["incrementalScans"]})
        elif args.cmd == "forget":
            existed = mem_path.exists()
            if existed:
                mem_path.unlink()
            _json_out({"deleted": existed})
        elif args.cmd == "facts":
            if args.set_path:
                facts = json.loads(Path(args.set_path).read_text(encoding="utf-8"))
                memory = set_facts(repo, memory, facts)
                save_memory(mem_path, memory)
                _json_out({"facts": len(memory["facts"]["items"])})
            else:
                _json_out(get_facts(repo, memory))
    except (ScanMemoryError, json.JSONDecodeError, OSError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
