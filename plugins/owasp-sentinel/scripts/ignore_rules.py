"""Gitignore-style matching for .owasp-sentinelignore, shared by memory.py and secret_scan.py (stdlib only).

Rules: blank lines and `#` comments are skipped; `*` and `?` never cross `/`, `**` does; a trailing `/` matches
directories only; a pattern with a leading or middle `/` is anchored to the repository root, otherwise it matches
at any depth; `!pattern` re-includes and the last matching rule wins; files under an ignored directory stay ignored.
"""
import re
from pathlib import Path

IGNORE_FILE = ".owasp-sentinelignore"


def _translate(body):
    """Glob body to a regex string, with gitignore `**` semantics."""
    out, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if body.startswith("**/", i) and (i == 0 or body[i - 1] == "/"):
            out.append("(?:.*/)?")
            i += 3
        elif body.startswith("**", i) and i + 2 == n and (i == 0 or body[i - 1] == "/"):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            end = body.find("]", i + 2 if body[i + 1:i + 2] in ("!", "^") else i + 1)
            if end == -1:
                out.append(re.escape(c))
                i += 1
                continue
            inner = body[i + 1:end]
            if inner[:1] in ("!", "^"):
                inner = "^" + inner[1:]
            out.append("[" + inner.replace("\\", "\\\\") + "]")
            i = end + 1
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(body[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def parse_ignore(text):
    """Return compiled rules: (regex, negate, dir_only, anchored)."""
    rules = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        if negate:
            line = line[1:]
        elif line.startswith("\\"):
            line = line[1:]
        dir_only = line.endswith("/")
        body = line.rstrip("/")
        anchored = "/" in body
        body = body.lstrip("/")
        if not body:
            continue
        rules.append((re.compile(_translate(body) + r"\Z", re.DOTALL), negate, dir_only, anchored))
    return rules


def load_ignore(repo):
    try:
        return parse_ignore((Path(repo) / IGNORE_FILE).read_text(encoding="utf-8"))
    except OSError:
        return []


def _decide(path, is_dir, rules):
    """True/False when a rule matches (last one wins), None when no rule does."""
    result = None
    name = path.rsplit("/", 1)[-1]
    for regex, negate, dir_only, anchored in rules:
        if dir_only and not is_dir:
            continue
        if regex.match(path if anchored else name):
            result = not negate
    return result


def is_ignored(path, rules):
    """True when the posix path, or one of its parent directories, is ignored."""
    path = str(path or "").replace("\\", "/").strip("/")
    if not path or not rules:
        return False
    parts = path.split("/")
    for i in range(1, len(parts)):
        if _decide("/".join(parts[:i]), True, rules):
            return True
    return bool(_decide(path, False, rules))
