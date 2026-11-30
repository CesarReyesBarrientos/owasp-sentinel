#!/usr/bin/env python3
"""PreToolUse guard for owasp-sentinel subagents (stdlib only).

Read-only agents (recon-mapper, category-scanner) may run only an allowlist of
read-only commands. fix-writer may run tests but not deliver, install or wipe.
The main session and agents from other plugins are never touched. Best-effort:
it parses shell syntax conservatively and denies what it cannot understand.
"""
import json
import re
import shlex
import sys

PLUGIN = "owasp-sentinel"
READ_ONLY = {"recon-mapper", "category-scanner"}
FIX_WRITER = "fix-writer"

OPERATORS = {"&&", "||", "|", ";", "&", "|&"}
REDIRECTS = {">", ">>", "<", "<<", "<<<", ">&", "<&", "&>", "&>>", ">|"}
SAFE_REDIRECT = re.compile(r"\s+\d?>\s*/dev/null|\s+\d?>&\d")
ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
MAX_DEPTH = 3

# --- read-only allowlist -------------------------------------------------
VERSION_ARGS = {
    "node": {"--version", "-v"}, "npm": {"--version", "-v"}, "pnpm": {"--version", "-v"},
    "yarn": {"--version", "-v"}, "python": {"--version", "-V"}, "python3": {"--version", "-V"},
    "pip": {"--version", "-V"}, "pip3": {"--version", "-V"}, "go": {"version"}, "java": {"-version", "--version"},
    "php": {"--version", "-v"}, "composer": {"--version", "-V"}, "ruby": {"--version", "-v"},
    "gem": {"--version", "-v"}, "bundle": {"--version", "-v"}, "cargo": {"--version", "-V"},
    "rustc": {"--version", "-V"}, "dotnet": {"--version"}, "git": {"--version"}, "deno": {"--version"},
    "bun": {"--version"}, "mvn": {"--version", "-v"}, "gradle": {"--version"},
    "pip-audit": {"--version"}, "govulncheck": {"-version", "--version"}, "osv-scanner": {"--version"},
    "trivy": {"--version", "version"}, "semgrep": {"--version"}, "gitleaks": {"version", "--version"},
    "trufflehog": {"--version"}, "jq": {"--version"},
}
READ_UTILS = {
    "ls", "cat", "head", "tail", "wc", "grep", "rg", "sort", "uniq", "cut", "file", "stat",
    "du", "tree", "which", "where", "pwd", "echo", "printf", "find", "test", "true", "jq", "cd",
}
# Utilities whose -o means something harmless (only-matching, long format, OR).
O_FLAG_SAFE = {"grep", "rg", "ls", "find"}
WRITE_FLAG = re.compile(r"^(-o.*|--output.*|--out=.*|--save-.*|--report-path.*|--autofix|--fix.*|--write.*)$")
FIND_DENY = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
RG_DENY_PREFIX = ("--pre",)
GIT_GLOBAL_OK = {"-C", "--no-pager", "-P"}
GIT_READ = {"ls-files", "log", "show", "diff", "status", "rev-parse", "blame", "grep", "shortlog", "describe", "ls-tree", "cat-file"}
GIT_ARG_DENY = re.compile(r"^(--ext-diff|--textconv|-O.*|--open-files-in-pager.*|--output.*|--exec.*|--upload-pack.*|--no-index)$")
FIX_WORDS = {"fix", "update", "install", "publish", "login", "logout", "add", "remove", "upgrade"}


def agent_name(agent_type):
    """Return our agent's bare name, or None for the main session and other plugins."""
    if not agent_type:
        return None
    if ":" in agent_type:
        plugin, _, name = agent_type.partition(":")
        return name if plugin == PLUGIN else None
    return agent_type


def tokenize(command):
    """Split into (operator_before, tokens) segments; raises ValueError on unparsable input."""
    lexer = shlex.shlex(command.replace("\r", " ").replace("\n", " ; "), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    segments, current, op = [], [], None
    for tok in lexer:
        if tok in OPERATORS:
            segments.append((op, current))
            current, op = [], tok
        else:
            current.append(tok)
    segments.append((op, current))
    return [(o, t) for o, t in segments if t]


def base(cmd):
    name = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def git_split(tokens):
    """Return (global_options, subcommand, rest)."""
    i, globals_ = 1, []
    while i < len(tokens) and tokens[i].startswith("-"):
        globals_.append(tokens[i])
        i += 2 if tokens[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env") else 1
    return globals_, (tokens[i] if i < len(tokens) else None), tokens[i + 1:]


def audit_ok(cmd, args):
    """Audit/secret scanners: report-only invocations."""
    if any(WRITE_FLAG.match(a) for a in args) or any(a in FIX_WORDS for a in args):
        return False
    if cmd == "npm":
        return bool(args) and args[0] in {"audit", "ls", "list", "outdated", "view"} and "signatures" not in args
    if cmd == "pnpm":
        return bool(args) and args[0] in {"audit", "ls", "list", "outdated"}
    if cmd == "yarn":
        return (bool(args) and args[0] in {"audit", "list", "outdated"}) or args[:2] == ["npm", "audit"]
    if cmd == "composer":
        return bool(args) and args[0] in {"audit", "show", "outdated"}
    if cmd in ("pip", "pip3"):
        return bool(args) and args[0] in {"list", "show", "freeze"}
    if cmd == "cargo":
        return bool(args) and args[0] in {"audit", "tree"}
    if cmd == "bundle":
        return args[:1] == ["audit"]
    if cmd == "pip-audit":
        # -r resolves requirements with pip (may build sdists and run setup.py) unless pip is disabled.
        uses_req = any(a in ("-r", "--requirement") or a.startswith("--requirement=") for a in args)
        return not uses_req or "--disable-pip" in args
    if cmd in ("govulncheck", "osv-scanner", "trufflehog"):
        return True
    if cmd == "trivy":
        return bool(args) and args[0] in {"fs", "filesystem", "config", "repo"} and not any(a.startswith("--download") for a in args)
    if cmd == "semgrep":
        return bool(args) and (args[0] in {"scan", "ci"} or args[0].startswith("--config"))
    if cmd == "gitleaks":
        return bool(args) and args[0] in {"detect", "dir", "git", "protect"} and "-r" not in args
    if cmd == "dotnet":
        return args[:2] == ["list", "package"] and "--vulnerable" in args
    return False


AUDIT_TOOLS = {"npm", "pnpm", "yarn", "composer", "pip", "pip3", "cargo", "bundle", "pip-audit", "govulncheck",
               "osv-scanner", "trufflehog", "trivy", "semgrep", "gitleaks", "dotnet"}


def read_only_segment_ok(tokens):
    if ENV_ASSIGN.match(tokens[0]):
        return False
    cmd, args = base(tokens[0]), tokens[1:]
    if len(args) == 1 and args[0] in VERSION_ARGS.get(cmd, ()):
        return True
    if cmd in READ_UTILS:
        if cmd not in O_FLAG_SAFE and any(WRITE_FLAG.match(a) for a in args):
            return False
        if cmd == "find":
            return not FIND_DENY & set(args)
        if cmd == "rg":
            return not any(a.startswith(RG_DENY_PREFIX) for a in args)
        return True
    if cmd == "git":
        globals_, sub, rest = git_split(tokens)
        if any(g not in GIT_GLOBAL_OK and not g.startswith("-C") for g in globals_):
            return False
        return sub in GIT_READ and not any(GIT_ARG_DENY.match(a) for a in rest)
    if cmd in AUDIT_TOOLS:
        return audit_ok(cmd, args)
    return False


def check_read_only(name, command):
    if "$(" in command or "`" in command or "<(" in command or ">(" in command:
        return False, f"owasp-sentinel guard: {name} is read-only; command or process substitution is not allowed."
    try:
        segments = tokenize(SAFE_REDIRECT.sub("", command))
    except ValueError:
        return False, f"owasp-sentinel guard: {name} is read-only; could not parse the command safely."
    for _, tokens in segments:
        if any(t in REDIRECTS for t in tokens):
            return False, f"owasp-sentinel guard: {name} is read-only; output redirection is not allowed."
        if not read_only_segment_ok(tokens):
            return False, (
                f"owasp-sentinel guard: {name} is read-only; command not allowed: {' '.join(tokens)}. "
                "Use Read/Grep/Glob or a read-only command listed in safety-rules.md."
            )
    return True, ""


# --- fix-writer denylist -------------------------------------------------
WRAPPERS_NO_ARGS = {"command", "exec", "time", "nohup", "builtin", "nice", "stdbuf", "chronic"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd"}
INTERPRETERS = SHELLS | {"python", "python3", "py", "node", "perl", "ruby", "php", "deno", "bun"}
SYSTEM_PKG = {"apt", "apt-get", "yum", "dnf", "brew", "choco", "winget", "scoop", "pacman", "apk", "snap", "port"}
INSTALLS = {
    "npm": {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "it",
            "install-test", "cit", "install-ci-test", "ci", "clean-install", "add", "update", "up", "upgrade",
            "uninstall", "un", "unlink", "remove", "rm", "r", "publish", "exec", "x", "link", "dedupe", "prune"},
    "yarn": {"add", "install", "upgrade", "up", "remove", "publish", "npm", "dlx", "dedupe"},
    "pnpm": {"add", "install", "i", "update", "up", "remove", "rm", "publish", "dlx", "exec", "dedupe", "prune"},
    "bun": {"add", "install", "i", "remove", "update", "publish", "x"},
    "pip": {"install", "uninstall", "download"},
    "pip3": {"install", "uninstall", "download"},
    "pipx": {"install", "upgrade", "uninstall", "run", "inject"},
    "uv": {"pip", "add", "remove", "sync", "lock", "tool"},
    "poetry": {"add", "install", "update", "remove", "lock", "publish"},
    "pdm": {"add", "install", "update", "remove", "sync", "lock", "publish"},
    "composer": {"require", "install", "update", "remove", "global"},
    "go": {"get", "install", "mod"},
    "cargo": {"add", "install", "update", "remove", "publish"},
    "gem": {"install", "update", "uninstall", "push"},
    "bundle": {"install", "update", "add", "remove"},
    "dotnet": {"add", "remove", "tool", "nuget", "workload"},
    "mvn": {"deploy", "install"},
}
GIT_DENY = {"commit", "push", "pull", "rebase", "merge", "tag", "clean", "checkout", "switch", "restore",
            "cherry-pick", "am", "update-ref", "filter-branch", "filter-repo", "gc", "prune", "revert", "rm", "mv",
            "replace", "symbolic-ref"}
GIT_DENY_WITH = {
    "reset": {"--hard", "--merge", "--keep"},
    "stash": {"drop", "clear", "pop"},
    "branch": {"-D", "-d", "--delete", "-m", "-M", "--move", "-f", "--force"},
    "worktree": {"remove", "prune", "move"},
    "reflog": {"expire", "delete"},
    "config": {"--global", "--system"},
    "remote": {"add", "remove", "rm", "set-url", "rename"},
}


def unwrap(tokens):
    """Strip env assignments and command wrappers; return (core_tokens, nested_scripts).

    nested_scripts holds strings passed to `sh -c` / `eval`, to be checked recursively.
    Returns (None, []) when the real command cannot be determined.
    """
    tokens = list(tokens)
    for _ in range(10):
        while tokens and ENV_ASSIGN.match(tokens[0]):
            tokens.pop(0)
        if not tokens:
            return None, []
        cmd = base(tokens[0])
        if cmd == "env":
            tokens.pop(0)
            while tokens and (tokens[0].startswith("-") or ENV_ASSIGN.match(tokens[0])):
                tokens.pop(0)
            continue
        if cmd in WRAPPERS_NO_ARGS:
            tokens.pop(0)
            while tokens and tokens[0].startswith("-"):
                flag = tokens.pop(0)
                if cmd == "nice" and flag == "-n" and tokens:
                    tokens.pop(0)
            continue
        if cmd == "timeout":
            tokens.pop(0)
            while tokens and tokens[0].startswith("-"):
                tokens.pop(0)
            if tokens:
                tokens.pop(0)  # duration
            continue
        if cmd == "xargs":
            tokens.pop(0)
            while tokens and tokens[0].startswith("-"):
                flag = tokens.pop(0)
                if flag in ("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a") and tokens:
                    tokens.pop(0)
            continue
        if cmd in ("npx", "bunx", "pnpx"):
            tokens.pop(0)
            while tokens and tokens[0].startswith("-"):
                flag = tokens.pop(0)
                if flag in ("-p", "--package") and tokens:
                    tokens.pop(0)
            continue
        if cmd == "eval":
            return ["eval"], [" ".join(tokens[1:])]
        if cmd in SHELLS and "-c" in tokens[1:]:
            idx = tokens.index("-c")
            return [tokens[0]], [tokens[idx + 1]] if idx + 1 < len(tokens) else []
        return tokens, []
    return None, []


def fix_writer_reason(tokens, op):
    cmd, args = base(tokens[0]), tokens[1:]
    if any(t.startswith("$") for t in tokens[:3]):
        return "commands built from variables cannot be checked"
    if cmd in ("sudo", "su", "doas", "runas"):
        return "privilege escalation is not allowed"
    if op in ("|", "|&") and cmd in INTERPRETERS:
        return "piping into an interpreter is not allowed"
    if cmd in SYSTEM_PKG:
        return "system package managers are not allowed"
    if cmd == "git":
        globals_, sub, rest = git_split(tokens)
        if any(g == "-c" or g.startswith(("--config-env", "--exec-path", "--git-dir", "--work-tree")) for g in globals_):
            return "git configuration overrides are not allowed"
        if sub is None or sub.startswith("$"):
            return "git subcommand cannot be determined"
        if sub in GIT_DENY or GIT_DENY_WITH.get(sub, set()) & set(rest) \
                or (sub == "reset" and any(a.startswith("--hard") for a in rest)):
            return f"git {sub} is reserved for the user (no delivery or discarding work)"
        return None
    if cmd in ("python", "python3", "py") and "-m" in args:
        module_args = args[args.index("-m") + 1:]
        if module_args[:1] in (["pip"], ["ensurepip"], ["pipx"], ["uv"]):
            return "package installs must be run or approved by the user"
    if cmd in INSTALLS and args and args[0] in INSTALLS[cmd]:
        return "package installs, publishing and lockfile changes must be run or approved by the user"
    if cmd == "yarn" and not args:
        return "bare yarn installs dependencies; ask the user"
    if cmd == "find" and {"-delete", "-exec", "-execdir", "-ok", "-okdir"} & set(args):
        return "find with -delete/-exec is not allowed"
    if cmd == "rm":
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
        long_flags = {a for a in args if a.startswith("--")}
        recursive = "r" in flags.lower() or "--recursive" in long_flags
        force = "f" in flags or "--force" in long_flags
        if recursive and force:
            return "recursive forced deletion is not allowed"
    return None


def check_fix_writer(command, depth=0):
    if depth > MAX_DEPTH:
        return False, "owasp-sentinel guard: fix-writer: command nesting too deep to check."
    if "<(" in command or ">(" in command:
        return False, "owasp-sentinel guard: fix-writer: process substitution is not allowed."
    try:
        segments = tokenize(command)
    except ValueError:
        return False, "owasp-sentinel guard: fix-writer: command could not be parsed safely."
    for op, tokens in segments:
        core, nested = unwrap(tokens)
        if core is None:
            return False, f"owasp-sentinel guard: fix-writer: cannot determine the real command: {' '.join(tokens)}"
        reason = fix_writer_reason(core, op)
        if reason:
            return False, f"owasp-sentinel guard: fix-writer: {reason}: {' '.join(tokens)}"
        for script in nested:
            ok, why = check_fix_writer(script, depth + 1)
            if not ok:
                return False, why
    return True, ""


def decide(data):
    """Return (allowed, reason) for one PreToolUse payload."""
    if not isinstance(data, dict) or data.get("tool_name") != "Bash":
        return True, ""
    name = agent_name(data.get("agent_type"))
    command = (data.get("tool_input") or {}).get("command") or ""
    if name in READ_ONLY:
        return check_read_only(name, command)
    if name == FIX_WRITER:
        return check_fix_writer(command)
    return True, ""


def main():
    try:
        data = json.loads(sys.stdin.read())
    except (ValueError, OSError):
        return 0
    allowed, reason = decide(data)
    if allowed:
        return 0
    print(reason, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
