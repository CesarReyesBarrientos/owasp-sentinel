#!/usr/bin/env python3
"""Hardcoded-secret detection for owasp-sentinel (stdlib only).

Subcommand:
  scan  Run gitleaks or trufflehog when available (builtin regex fallback), report tracked .env files,
        and write A04 raw findings with every secret value masked. Paths matching .owasp-sentinelignore are
        skipped; generic assignments in test/fixture/example paths are dropped unless --include-tests.

Loaded by tests under another module name: as a script it never shadows the stdlib "secrets" module.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from findings import FindingsError, validate_finding, write_text  # noqa: E402
from ignore_rules import is_ignored, load_ignore  # noqa: E402

TOOLS = ("gitleaks", "trufflehog")
SKIP_DIRS = {".git", ".owasp-sentinel", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "poetry.lock", "Pipfile.lock",
             "composer.lock", "Gemfile.lock", "Cargo.lock", "go.sum", "packages.lock.json", "bun.lockb"}
ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}
LOW_DIRS = {"test", "tests", "__tests__", "fixtures", "examples", "docs"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "fixtures", "testdata", "examples"}
TEST_FILE = re.compile(r"(?:_test|\.test|\.spec)\.[^./]+$")
MAX_BYTES = 1024 * 1024
TOOL_TIMEOUT = 900

BUILTIN = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("slack", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("stripe", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
]
GENERIC = re.compile(
    r"(?i)([A-Za-z0-9_.-]*(?:password|passwd|secret|api_key|apikey|token|jwt_secret)[A-Za-z0-9_]*)['\"]?\s*[:=]\s*"
    r"['\"]([^'\"]{8,})['\"]")
PLACEHOLDER = re.compile(r"(?i)process\.env|os\.environ|getenv|\$\{|changeme|example|xxx|^your[_-]|^<.*>$")

KIND_LABEL = {
    "private-key": "Private key", "aws": "AWS access key", "gcp": "Google Cloud credential",
    "azure": "Azure credential", "github": "GitHub token", "gitlab": "GitLab token", "slack": "Slack token",
    "stripe": "Stripe live key", "twilio": "Twilio credential", "sendgrid": "SendGrid API key",
    "generic": "Hardcoded secret",
}
CRITICAL_KINDS = {"private-key", "aws", "gcp", "azure", "github", "gitlab", "slack", "stripe", "twilio", "sendgrid"}
KIND_HINTS = [("private-key", ("private-key", "privatekey", "private_key")), ("aws", ("aws",)),
              ("gcp", ("gcp", "google")), ("azure", ("azure",)), ("github", ("github",)), ("gitlab", ("gitlab",)),
              ("slack", ("slack",)), ("stripe", ("stripe",)), ("twilio", ("twilio",)), ("sendgrid", ("sendgrid",))]


def mask(value):
    """Show at most a third of the value (and never more than 4 characters)."""
    value = value or ""
    return value[:min(4, len(value) // 3)] + "****"


def find_tool(name):
    return shutil.which(name)


def kind_of(*names):
    text = " ".join(n or "" for n in names).lower()
    for kind, hints in KIND_HINTS:
        if any(h in text for h in hints):
            return kind
    return "generic"


def rel_path(repo, file):
    file = (file or "").replace("\\", "/")
    root = str(Path(repo).resolve()).replace("\\", "/").rstrip("/")
    for prefix in (root, str(repo).replace("\\", "/").rstrip("/")):
        if prefix and file.lower().startswith(prefix.lower() + "/"):
            return file[len(prefix) + 1:]
    return file[2:] if file.startswith("./") else file


def is_env_file(path):
    return Path(path).name.startswith(".env")


def is_link_or_env(path):
    """Symlinks are never read: one could point at a .env file or outside the repository."""
    path = Path(path)
    try:
        return path.is_symlink() or is_env_file(path.resolve().name)
    except (OSError, RuntimeError):
        return True


def excluded(path, repo):
    parts = path.split("/")
    if any(p in (".owasp-sentinel", ".git") for p in parts[:-1]) or is_env_file(path):
        return True
    full = Path(repo) / path
    return any(p.is_symlink() for p in [full, *full.parents][:len(parts)]) or is_link_or_env(full)


def is_test_path(path):
    """Test, fixture and example files, where generic password/token assignments are almost always fake."""
    parts = path.split("/")
    return bool(set(parts[:-1]) & TEST_DIRS) or bool(TEST_FILE.search(parts[-1]))


def is_placeholder(value):
    return bool(PLACEHOLDER.search(value.strip()))


def builtin_scan(repo):
    hits = []
    root = Path(repo)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name in LOCKFILES or name.endswith(".lock") or is_env_file(name):
                continue
            path = Path(dirpath) / name
            if is_link_or_env(path):
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue
            rel = path.relative_to(root).as_posix()
            for lineno, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
                taken = []
                for kind, rx in BUILTIN:
                    for m in rx.finditer(line):
                        taken.append(m.span())
                        hits.append({"file": rel, "line": lineno, "kind": kind, "rule": kind,
                                     "masked": "PEM header" if kind == "private-key" else mask(m.group(0)),
                                     "verified": False})
                for m in GENERIC.finditer(line):
                    value = m.group(2)
                    if is_placeholder(value) or any(s <= m.start(2) < e for s, e in taken):
                        continue
                    hits.append({"file": rel, "line": lineno, "kind": "generic", "rule": m.group(1),
                                 "masked": mask(value), "verified": False})
    return hits


def parse_gitleaks(data, repo):
    hits = []
    for item in data or []:
        secret = item.get("Secret") or ""
        hits.append({"file": rel_path(repo, item.get("File")), "line": int(item.get("StartLine") or 1),
                     "kind": kind_of(item.get("RuleID"), item.get("Description")), "rule": item.get("RuleID") or "secret",
                     "masked": "****" if secret in ("", "REDACTED") else mask(secret), "verified": False})
    return hits


def parse_trufflehog(items, repo):
    hits = []
    for item in items:
        meta = (item.get("SourceMetadata") or {}).get("Data") or {}
        src = next(iter(meta.values()), {}) if meta else {}
        raw = item.get("Raw") or ""
        hits.append({"file": rel_path(repo, src.get("file")), "line": int(src.get("line") or 1),
                     "kind": kind_of(item.get("DetectorName")), "rule": item.get("DetectorName") or "secret",
                     "masked": mask(raw) if raw else "****", "verified": bool(item.get("Verified"))})
    return hits


def load_tool_input(path, tool, repo):
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return (tool if tool in TOOLS else "gitleaks"), []
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    if tool not in TOOLS:
        tool = "trufflehog" if any("DetectorName" in i or "SourceMetadata" in i for i in items) else "gitleaks"
    return tool, (parse_gitleaks(items, repo) if tool == "gitleaks" else parse_trufflehog(items, repo))


def run_tool(tool, exe, repo):
    """Run the tool with redaction and captured output so no secret reaches the terminal."""
    if tool == "gitleaks":
        fd, report = tempfile.mkstemp(suffix=".json", prefix="owasp-gitleaks-")
        os.close(fd)
        try:
            proc = subprocess.run([exe, "detect", "--no-git", "--source", str(repo), "--redact", "--no-banner",
                                   "--report-format", "json", "--report-path", report, "--exit-code", "0"],
                                  capture_output=True, text=True, timeout=TOOL_TIMEOUT)
            if proc.returncode != 0:
                raise FindingsError(f"gitleaks exited with code {proc.returncode}")
            text = Path(report).read_text(encoding="utf-8").strip()
            return parse_gitleaks(json.loads(text) if text else [], repo)
        finally:
            Path(report).unlink(missing_ok=True)
    proc = subprocess.run([exe, "filesystem", str(repo), "--json", "--no-update"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TOOL_TIMEOUT)
    if proc.returncode not in (0, 183):
        raise FindingsError(f"trufflehog exited with code {proc.returncode}")
    items = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return parse_trufflehog(items, repo)


def tracked_env_files(repo):
    try:
        proc = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    files = [f for f in proc.stdout.decode("utf-8", errors="replace").split("\0") if f]
    return sorted(f for f in files if is_env_file(f) and Path(f).name not in ENV_TEMPLATES)


def severity_for(hit):
    if set(hit["file"].split("/")[:-1]) & LOW_DIRS:
        return "low"
    return "critical" if hit["kind"] in CRITICAL_KINDS else "high"


def secret_finding(hit, seq):
    label = KIND_LABEL.get(hit["kind"], KIND_LABEL["generic"])
    where = f"{hit['file']}:{hit['line']}"
    detail = "a PEM private key block" if hit["kind"] == "private-key" else f"value {hit['masked']} (masked)"
    return {
        "id": f"A04-S{seq:03d}", "category": "A04", "title": f"{label} hardcoded in source",
        "severity": severity_for(hit), "confidence": "high" if hit["verified"] else "medium", "cwe": ["CWE-798"],
        "location": {"file": hit["file"], "line": hit["line"], "symbol": hit["rule"]},
        "evidence": f"{where} contains {detail} matched by rule '{hit['rule']}'"
                    + (" and the tool verified it is live." if hit["verified"] else "."),
        "exploit": f"Anyone with read access to the repository, a fork, a build artifact or its git history can copy "
                   f"this {label.lower()} and use it with the same privileges as the application.",
        "fix": f"Rotate or revoke this {label.lower()} now, then load it from an environment variable or a secret "
               f"manager instead of {hit['file']}. Removing it from the file is not enough: the old value stays in "
               f"git history, so rotate it and, if needed, purge history (git filter-repo) and force-push.",
        "rootCause": f"hardcoded-secret:{hit['kind']}", "related": [],
    }


def env_finding(path, seq):
    return {
        "id": f"A04-S{seq:03d}", "category": "A04", "title": "Environment file committed to the repository",
        "severity": "high", "confidence": "high", "cwe": ["CWE-538", "CWE-312"],
        "location": {"file": path, "line": 1, "symbol": Path(path).name},
        "evidence": f"{path} is tracked by git (git ls-files). Its contents were not read; environment files usually "
                    f"hold credentials and connection strings.",
        "exploit": "Anyone who can clone the repository or read its history gets every value in this file, "
                   "including any credentials it holds.",
        "fix": f"Run git rm --cached {path}, add it to .gitignore, commit a {Path(path).name}.example with "
               f"placeholder values, and rotate every secret it contained: they remain in git history (purge it with "
               f"git filter-repo if needed).",
        "rootCause": "committed-env-file", "related": [],
    }


def scan(repo, tool="auto", input_path=None, include_tests=False):
    repo = Path(repo)
    ignore = load_ignore(repo)
    if input_path:
        used, hits = load_tool_input(input_path, tool, repo)
    elif tool == "builtin":
        used, hits = "builtin", builtin_scan(repo)
    else:
        candidates = TOOLS if tool == "auto" else (tool,)
        used, hits = None, None
        for name in candidates:
            exe = find_tool(name)
            if not exe:
                continue
            try:
                hits, used = run_tool(name, exe, repo), name
                break
            except (OSError, subprocess.TimeoutExpired, ValueError, FindingsError) as exc:
                if tool != "auto":
                    raise FindingsError(f"{name} failed: {exc}")
        if used is None:
            if tool != "auto":
                raise FindingsError(f"{tool} is not installed or not on PATH")
            used, hits = "builtin", builtin_scan(repo)
    seen, kept = set(), []
    for hit in hits:
        key = (hit["file"], hit["line"], hit["kind"])
        if not hit["file"] or excluded(hit["file"], repo) or key in seen or is_ignored(hit["file"], ignore):
            continue
        if hit["kind"] == "generic" and not include_tests and is_test_path(hit["file"]):
            continue
        seen.add(key)
        kept.append(hit)
    envs = [e for e in tracked_env_files(repo) if not is_ignored(e, ignore)]
    found = [secret_finding(h, i) for i, h in enumerate(kept, 1)]
    found += [env_finding(p, len(found) + i) for i, p in enumerate(envs, 1)]
    for f in found:
        validate_finding(f)
    return {"category": "A04", "tool": used, "findings": found}, len(envs)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="detect hardcoded secrets and tracked .env files")
    s.add_argument("--repo", default=".")
    s.add_argument("--out", required=True, help="raw findings JSON, e.g. .owasp-sentinel/raw/secrets.json")
    s.add_argument("--tool", choices=["auto", "gitleaks", "trufflehog", "builtin"], default="auto")
    s.add_argument("--input", help="parse an existing gitleaks or trufflehog JSON report instead of running a tool")
    s.add_argument("--include-tests", action="store_true",
                   help="keep generic password/secret/token matches in test, fixture and example paths")
    args = p.parse_args(argv)
    try:
        result, env_count = scan(args.repo, args.tool, args.input, args.include_tests)
    except (FindingsError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    write_text(args.out, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"tool": result["tool"], "findings": len(result["findings"]), "envFilesTracked": env_count}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
