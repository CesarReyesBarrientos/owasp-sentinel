#!/usr/bin/env python3
"""Find security controls removed by a change (stdlib only).

Subcommand:
  scan  Diff the merge base of <base> and HEAD against the working tree (one diff, so committed and
        uncommitted changes are netted) and list removed lines that carried a security-control
        marker (auth guard, CSRF, rate limit, signature check, sanitizer, validator...) whose identifier does not
        reappear in an added line of the same file. The output is a list of leads for the scanners, not findings.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from findings import FindingsError, write_text  # noqa: E402

# Ordered most specific first; a span claimed by an earlier marker is not matched again.
MARKERS = [
    (r"middleware\(\s*\[?\s*['\"]auth[^'\"]*['\"]", "A07"),
    (r"@PreAuthorize\b|@Secured\b|@RolesAllowed\b|\[Authorize\b[^\]]*\]", "A01"),
    (r"\bpermission_required\b|\brequireRole\w*|\bauthoriz\w*", "A01"),
    (r"\blogin_required\b|\brequireAuth\w*|\brequireLogin\w*|\bisAuthenticated\b|\bensureLoggedIn\b|\bauthenticat\w*", "A07"),
    # Express-style middleware passed by name, e.g. app.use(auth) or router.get('/x', verifyToken, handler).
    (r"(?<=[(,])\s*\b(?:auth|authMiddleware|authGuard|withAuth|jwtAuth|checkAuth|checkJwt|verifyToken|verifyJwt"
     r"|protect|protected|requireUser|isLoggedIn|isAuth|ensureAuth\w*)\b(?=\s*[,)])", "A07"),
    (r"\bjwt\.verify\b", "A07"),
    (r"\bcsurf\b|\bCsrfViewMiddleware\b|\bVerifyCsrfToken\b|\w*csrf\w*", "A01"),
    (r"\bhelmet\b", "A02"),
    (r"\brateLimit\w*|\brate_limit\w*|\w*throttl\w*", "A07"),
    (r"\btimingSafeEqual\b|\bcompare_digest\b|\bhmac\.compare\w*|\bverify_?signature\b|\bverifySignature\b", "A08"),
    (r"\b\w*verify\w*(?=\s*\()", "A08"),
    (r"\bhtmlspecialchars\b|\b\w*sanitiz\w*|\b\w*escape\w*", "A05"),
    (r"\b\w*validat(?:e|or|ion)\w*", "A05"),
]
MARKERS = [(re.compile(rx, re.IGNORECASE), cat) for rx, cat in MARKERS]
COMMENT = re.compile(r"^\s*(?://|#(?!\[)|/\*|\*|--|<!--)")
HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@")


def git(repo, *args):
    proc = subprocess.run(["git", "-C", str(repo), "-c", "core.quotePath=false", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout, proc.stderr


def normalize(token):
    return re.sub(r"[\s'\"]", "", token).lower()


def markers_in(line):
    found, taken = [], []
    for rx, cat in MARKERS:
        for m in rx.finditer(line):
            if any(s < m.end() and m.start() < e for s, e in taken):
                continue
            taken.append(m.span())
            found.append((m.start(), m.group(0), cat))
    return [(tok, cat) for _, tok, cat in sorted(found)]


def header_path(value, prefix):
    """Path of a ---/+++ line: drops git's trailing TAB, unquotes C-style quoting and strips a/ or b/."""
    value = value.rstrip("\t")
    if value == "/dev/null":
        return None
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1].encode("utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    return value.removeprefix(prefix)


def parse_diff(text, against):
    """Return removed lines [(file, old_line, text, against)] and added lines {file: [text]}."""
    removed, added = [], {}
    old_path = new_path = None
    old_no, in_header = 0, False
    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            old_path = new_path = None
            in_header = True
            continue
        m = HUNK.match(raw)
        if m:
            old_no, in_header = int(m.group(1)), False
            continue
        if in_header:
            if raw.startswith("--- "):
                old_path = header_path(raw[4:], "a/")
            elif raw.startswith("+++ "):
                new_path = header_path(raw[4:], "b/")
            continue
        file = new_path or old_path
        if not file:
            continue
        if raw.startswith("-"):
            removed.append((file, old_no, raw[1:], against))
            old_no += 1
        elif raw.startswith("+"):
            added.setdefault(file, []).append(raw[1:])
    return removed, added


def scan(repo, base):
    code, _, _ = git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    if code != 0:
        raise FindingsError(f"base ref '{base}' does not exist in {repo}")
    code, out, err = git(repo, "merge-base", base, "HEAD")
    if code != 0:
        raise FindingsError(f"no common ancestor between '{base}' and HEAD: {err.strip()}")
    # One diff from the merge base to the working tree nets committed and uncommitted changes together.
    args = ["diff", "--no-color", "--no-ext-diff", "-M", "--unified=0", out.strip()]
    code, out, err = git(repo, *args)
    if code != 0:
        raise FindingsError(f"git {' '.join(args)} failed: {err.strip()}")
    removed, added = parse_diff(out, "base")
    added_tokens = {f: {normalize(t) for line in lines for t, _ in markers_in(line)} for f, lines in added.items()}
    leads, seen = [], set()
    for file, line_no, text, against in removed:
        if COMMENT.match(text):
            continue
        for token, cat in markers_in(text):
            key = (file, line_no, against, normalize(token))
            if normalize(token) in added_tokens.get(file, set()) or key in seen:
                continue
            seen.add(key)
            leads.append({"file": file, "removedLine": line_no, "text": text.strip()[:200], "marker": token.strip(),
                          "likelyCategory": cat, "against": against})
    return leads


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="list removed security controls as leads")
    s.add_argument("--repo", default=".")
    s.add_argument("--base", required=True, help="base ref of the change, e.g. origin/main")
    s.add_argument("--out", required=True, help="e.g. .owasp-sentinel/removed-controls.json")
    args = p.parse_args(argv)
    try:
        leads = scan(args.repo, args.base)
    except (FindingsError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    write_text(args.out, json.dumps(leads, indent=2, ensure_ascii=False) + "\n")
    by_cat = {}
    for lead in leads:
        by_cat[lead["likelyCategory"]] = by_cat.get(lead["likelyCategory"], 0) + 1
    print(json.dumps({"leads": len(leads), "byCategory": dict(sorted(by_cat.items()))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
