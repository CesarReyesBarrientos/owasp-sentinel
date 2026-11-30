import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "owasp-sentinel" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import findings as fx  # noqa: E402

# Loaded under another name so the script never shadows the stdlib "secrets" module.
_spec = importlib.util.spec_from_file_location("owasp_secrets", SCRIPTS / "secret_scan.py")
sx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sx)

# Built at runtime so this source file never holds a full secret literal.
AWS_KEY = "AKIA" + "Q3ZT7RWX" + "LMNB4KPD"
GITHUB_TOKEN = "ghp" + "_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
SLACK_TOKEN = "xox" + "b-" + "1234567890-0987654321-" + "AbCdEfGhIjKlMnOp"
STRIPE_KEY = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GENERIC_VALUE = "S3cr3t" + "Valu3" + "Zq9wX"
PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
ENV_SECRET = "EnvOnly" + "Secret" + "Value77"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def write(repo, rel, text):
    p = Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = sx.main(argv)
    return code, out.getvalue()


def _can_symlink():
    with tempfile.TemporaryDirectory() as d:
        try:
            os.symlink("target", Path(d) / "link")
            return True
        except (OSError, NotImplementedError):
            return False


CAN_SYMLINK = _can_symlink()


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.repo = Path(self._tmp.name)
        self.out = self.repo / ".owasp-sentinel" / "raw" / "secrets.json"

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, *extra):
        code, stdout = run(["scan", "--repo", str(self.repo), "--out", str(self.out), *extra])
        self.assertEqual(code, 0, stdout)
        text = self.out.read_text(encoding="utf-8")
        return json.loads(text), text, stdout


class BuiltinDetectionTests(Base):
    def setUp(self):
        super().setUp()
        write(self.repo, "src/aws.js", f'const key = "{AWS_KEY}";\n')
        write(self.repo, "src/key.pem", f"{PEM_HEADER}\nMIIEowIBAAKCAQEA\n")
        write(self.repo, "src/gh.py", f'TOKEN_GH = "{GITHUB_TOKEN}"\n')
        write(self.repo, "src/slack.js", f'const hook = "{SLACK_TOKEN}";\n')
        write(self.repo, "src/pay.rb", f'Stripe.api_key = "{STRIPE_KEY}"\n')
        write(self.repo, "src/config.py", f'\n\nDB_PASSWORD = "{GENERIC_VALUE}"\n')

    def test_detects_each_pattern_with_builtin(self):
        data, _, _ = self.scan("--tool", "builtin")
        self.assertEqual(data["category"], "A04")
        self.assertEqual(data["tool"], "builtin")
        files = {f["location"]["file"] for f in data["findings"]}
        self.assertEqual(files, {"src/aws.js", "src/key.pem", "src/gh.py", "src/slack.js", "src/pay.rb", "src/config.py"})
        by_file = {f["location"]["file"]: f for f in data["findings"]}
        self.assertEqual(by_file["src/config.py"]["location"]["line"], 3)
        self.assertEqual(by_file["src/config.py"]["severity"], "high")
        for f in ("src/aws.js", "src/key.pem", "src/gh.py", "src/slack.js", "src/pay.rb"):
            self.assertEqual(by_file[f]["severity"], "critical", f)

    def test_findings_follow_raw_shape_and_validate(self):
        data, _, _ = self.scan("--tool", "builtin")
        ids = [f["id"] for f in data["findings"]]
        self.assertEqual(ids, [f"A04-S{i:03d}" for i in range(1, len(ids) + 1)])
        for f in data["findings"]:
            fx.validate_finding(f)
            self.assertEqual(f["category"], "A04")
            self.assertEqual(f["cwe"], ["CWE-798"])
            self.assertEqual(f["confidence"], "medium")
            self.assertIn("rotate", f["fix"].lower())
            self.assertIn("history", f["fix"].lower())
        self.assertTrue((self.repo / ".owasp-sentinel" / ".gitignore").exists())

    def test_secret_values_are_masked_everywhere(self):
        data, text, stdout = self.scan("--tool", "builtin")
        for value in (AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN, STRIPE_KEY, GENERIC_VALUE):
            self.assertNotIn(value, text)
            self.assertNotIn(value, stdout)
            self.assertNotIn(value[5:], text)
        self.assertIn(AWS_KEY[:4] + "****", text)
        self.assertIn(GENERIC_VALUE[:4] + "****", text)
        summary = json.loads(stdout.strip().splitlines()[-1])
        self.assertEqual(summary, {"tool": "builtin", "findings": 6, "envFilesTracked": 0})

    def test_auto_falls_back_to_builtin_without_tools(self):
        original = sx.find_tool
        sx.find_tool = lambda name: None
        try:
            data, _, stdout = self.scan()
        finally:
            sx.find_tool = original
        self.assertEqual(data["tool"], "builtin")
        self.assertEqual(json.loads(stdout.strip().splitlines()[-1])["tool"], "builtin")


class BuiltinFilteringTests(Base):
    def test_placeholders_and_env_lookups_are_ignored(self):
        write(self.repo, "src/app.js", "\n".join([
            'const password = process.env.DB_PASSWORD;',
            'const api_key = "process.env.API_KEY_VALUE";',
            'token: "${API_TOKEN_VALUE}"',
            'password: "changeme123"',
            'secret = "example-secret-value"',
            'apikey = "xxxxxxxxxxxx"',
            'api_key = "your_api_key_here"',
            'jwt_secret = "<your-jwt-secret>"',
            'passwd = os.environ.get("PASSWD_VALUE")',
            'token = getenv("TOKEN_NAME_X")',
            'secret = "os.environ[SECRET_KEY]"',
        ]) + "\n")
        data, _, _ = self.scan("--tool", "builtin")
        self.assertEqual(data["findings"], [])

    def test_skips_vendored_lock_binary_and_large_files(self):
        line = f'password = "{GENERIC_VALUE}"\n'
        for rel in ("node_modules/x/a.js", "vendor/a.php", "dist/a.js", "build/a.js", ".git/config",
                    ".owasp-sentinel/raw/a.json", "package-lock.json", "yarn.lock"):
            write(self.repo, rel, line)
        (self.repo / "bin.dat").write_bytes(b"\x00\x01" + line.encode())
        write(self.repo, "big.txt", line + "a" * (1024 * 1024 + 10))
        data, _, _ = self.scan("--tool", "builtin")
        self.assertEqual(data["findings"], [])

    def test_test_and_docs_paths_get_low_severity(self):
        for rel in ("tests/a.py", "test/b.py", "src/__tests__/c.js", "fixtures/d.json", "examples/e.py", "docs/f.md"):
            write(self.repo, rel, f'password = "{GENERIC_VALUE}"\n')
        write(self.repo, "tests/aws.py", f'KEY = "{AWS_KEY}"\n')
        data, _, _ = self.scan("--tool", "builtin", "--include-tests")
        self.assertEqual(len(data["findings"]), 7)
        self.assertTrue(all(f["severity"] == "low" for f in data["findings"]))

    def test_generic_matches_in_test_paths_are_dropped_by_default(self):
        for rel in ("tests/a.py", "test/b.py", "src/__tests__/c.js", "spec/d.rb", "fixtures/e.json", "pkg/testdata/f.txt",
                    "examples/g.py", "evals/fixtures/app/h.js", "src/db_test.go", "src/api.test.ts", "src/api.spec.js"):
            write(self.repo, rel, f'password = "{GENERIC_VALUE}"\n')
        write(self.repo, "tests/aws.py", f'KEY = "{AWS_KEY}"\n')
        write(self.repo, "tests/key.pem", f"{PEM_HEADER}\nMIIEowIBAAKCAQEA\n")
        write(self.repo, "docs/f.md", f'password = "{GENERIC_VALUE}"\n')
        write(self.repo, "src/testing.py", f'password = "{GENERIC_VALUE}"\n')
        data, _, _ = self.scan("--tool", "builtin")
        got = sorted((f["location"]["file"], f["severity"]) for f in data["findings"])
        self.assertEqual(got, [("docs/f.md", "low"), ("src/testing.py", "high"), ("tests/aws.py", "low"), ("tests/key.pem", "low")])

    def test_generic_tool_hits_in_test_paths_are_dropped(self):
        for rel in ("tests/a.py", "tests/b.py"):
            write(self.repo, rel, "x = 1\n")
        report = self.repo / "gl.json"
        report.write_text(json.dumps([
            {"RuleID": "generic-api-key", "File": "tests/a.py", "StartLine": 1, "Secret": "REDACTED"},
            {"RuleID": "aws-access-token", "File": "tests/b.py", "StartLine": 1, "Secret": "REDACTED"},
        ]), encoding="utf-8")
        data, _, _ = self.scan("--input", str(report), "--tool", "gitleaks")
        self.assertEqual([f["location"]["file"] for f in data["findings"]], ["tests/b.py"])

    def test_ignore_file_excludes_paths(self):
        write(self.repo, ".owasp-sentinelignore", "# third party\nthird_party/\n*.generated.js\n")
        write(self.repo, "third_party/lib/a.js", f'const key = "{AWS_KEY}";\n')
        write(self.repo, "web/x.generated.js", f'const key = "{AWS_KEY}";\n')
        write(self.repo, "src/a.js", f'const key = "{AWS_KEY}";\n')
        data, _, _ = self.scan("--tool", "builtin")
        self.assertEqual([f["location"]["file"] for f in data["findings"]], ["src/a.js"])


class EnvFileTests(Base):
    def setUp(self):
        super().setUp()
        git(self.repo, "init", "-q")
        write(self.repo, ".env", f"API_TOKEN={ENV_SECRET}\npassword = \"{ENV_SECRET}\"\n")
        write(self.repo, "config/.env.production", f'secret = "{ENV_SECRET}"\n')
        write(self.repo, ".env.example", f'password = "{ENV_SECRET}"\n')
        write(self.repo, ".env.local", f'password = "{ENV_SECRET}"\n')
        git(self.repo, "add", ".env", "config/.env.production", ".env.example")

    def test_tracked_env_files_reported_without_reading_contents(self):
        data, text, stdout = self.scan("--tool", "builtin")
        self.assertNotIn(ENV_SECRET, text)
        self.assertNotIn(ENV_SECRET, stdout)
        self.assertNotIn(ENV_SECRET[:4] + "****", text)
        env = [f for f in data["findings"] if f["title"] == "Environment file committed to the repository"]
        self.assertEqual(sorted(f["location"]["file"] for f in env), [".env", "config/.env.production"])
        self.assertEqual(len(data["findings"]), 2)
        for f in env:
            fx.validate_finding(f)
            self.assertEqual(f["category"], "A04")
            self.assertEqual(f["severity"], "high")
            self.assertEqual(f["location"]["line"], 1)
            self.assertTrue(set(f["cwe"]) <= {"CWE-538", "CWE-312"} and f["cwe"])
        self.assertEqual(json.loads(stdout.strip().splitlines()[-1])["envFilesTracked"], 2)

    def test_tool_hits_inside_env_files_are_dropped(self):
        report = [{"RuleID": "generic-api-key", "Description": "Generic API Key", "File": ".env.local",
                   "StartLine": 1, "Secret": "REDACTED", "Match": "password = REDACTED"}]
        path = self.repo / "gl.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        data, _, _ = self.scan("--input", str(path))
        self.assertEqual({f["location"]["file"] for f in data["findings"]}, {".env", "config/.env.production"})


    @unittest.skipUnless(CAN_SYMLINK, "symlink creation is not permitted on this machine")
    def test_builtin_scan_does_not_follow_a_symlink_to_an_env_file(self):
        os.symlink(".env.local", self.repo / "settings.txt")
        data, text, stdout = self.scan("--tool", "builtin")
        self.assertNotIn("settings.txt", text)
        self.assertNotIn(ENV_SECRET[:4], text)
        self.assertEqual(len(data["findings"]), 2)

    @unittest.skipUnless(CAN_SYMLINK, "symlink creation is not permitted on this machine")
    def test_tool_hits_in_symlinks_are_dropped(self):
        os.symlink(".env.local", self.repo / "settings.txt")
        write(self.repo, "src/real.js", "x = 1;" + chr(10))
        os.symlink("real.js", self.repo / "src" / "alias.js")
        report = [{"RuleID": "generic-api-key", "Description": "Generic API Key", "File": name,
                   "StartLine": 1, "Secret": "REDACTED"} for name in ("settings.txt", "src/alias.js")]
        path = self.repo / "gl.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        data, _, _ = self.scan("--input", str(path))
        self.assertEqual({f["location"]["file"] for f in data["findings"]}, {".env", "config/.env.production"})


class ToolInputTests(Base):
    def test_parses_gitleaks_report(self):
        report = [
            {"Description": "AWS Access Key", "StartLine": 12, "EndLine": 12, "StartColumn": 9, "EndColumn": 28,
             "Match": "REDACTED", "Secret": "REDACTED", "File": str(self.repo / "src" / "aws.js"),
             "SymlinkFile": "", "Commit": "", "Entropy": 3.6, "Author": "", "Email": "", "Date": "",
             "Message": "", "Tags": [], "RuleID": "aws-access-token", "Fingerprint": "src/aws.js:aws-access-token:12"},
            {"Description": "Generic API Key", "StartLine": 4, "Match": "api_key = REDACTED", "Secret": "REDACTED",
             "File": "tests/helpers.py", "RuleID": "generic-api-key", "Entropy": 4.1, "Tags": []},
            {"Description": "Generic API Key", "StartLine": 2, "Secret": "REDACTED", "File": ".owasp-sentinel/raw/x.json",
             "RuleID": "generic-api-key"},
        ]
        path = self.repo / "gl.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        data, _, stdout = self.scan("--input", str(path), "--include-tests")
        self.assertEqual(data["tool"], "gitleaks")
        self.assertEqual(len(data["findings"]), 2)
        aws, generic = data["findings"]
        self.assertEqual(aws["location"], {"file": "src/aws.js", "line": 12, "symbol": "aws-access-token"})
        self.assertEqual(aws["severity"], "critical")
        self.assertEqual(aws["confidence"], "medium")
        self.assertEqual(generic["severity"], "low")
        for f in data["findings"]:
            fx.validate_finding(f)
        self.assertEqual(json.loads(stdout.strip().splitlines()[-1])["tool"], "gitleaks")

    def test_gitleaks_unredacted_secret_is_masked(self):
        report = [{"Description": "Stripe Access Token", "StartLine": 1, "Match": f'key = "{STRIPE_KEY}"',
                   "Secret": STRIPE_KEY, "File": "src/pay.js", "RuleID": "stripe-access-token"}]
        path = self.repo / "gl.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        data, text, stdout = self.scan("--input", str(path), "--tool", "gitleaks")
        self.assertNotIn(STRIPE_KEY, text)
        self.assertNotIn(STRIPE_KEY, stdout)
        self.assertIn(STRIPE_KEY[:4] + "****", text)
        self.assertEqual(data["findings"][0]["severity"], "critical")

    def test_parses_trufflehog_ndjson(self):
        lines = [
            {"SourceMetadata": {"Data": {"Filesystem": {"file": str(self.repo / "src" / "gh.py"), "line": 7}}},
             "SourceID": 1, "SourceType": 15, "SourceName": "trufflehog - filesystem", "DetectorType": 8,
             "DetectorName": "Github", "DecoderName": "PLAIN", "Verified": True, "Raw": GITHUB_TOKEN,
             "RawV2": "", "Redacted": "", "ExtraData": {"username": "someone"}, "StructuredData": None},
            {"SourceMetadata": {"Data": {"Filesystem": {"file": "src/settings.py", "line": 3}}},
             "DetectorName": "URI", "Verified": False, "Raw": "https://user:" + GENERIC_VALUE + "@db.local",
             "Redacted": "https://user:********@db.local"},
        ]
        path = self.repo / "th.json"
        path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
        data, text, stdout = self.scan("--input", str(path))
        self.assertEqual(data["tool"], "trufflehog")
        gh, uri = data["findings"]
        self.assertEqual(gh["location"]["file"], "src/gh.py")
        self.assertEqual(gh["location"]["line"], 7)
        self.assertEqual(gh["confidence"], "high")
        self.assertEqual(gh["severity"], "critical")
        self.assertEqual(uri["confidence"], "medium")
        self.assertEqual(uri["severity"], "high")
        for value in (GITHUB_TOKEN, GENERIC_VALUE):
            self.assertNotIn(value, text)
            self.assertNotIn(value, stdout)
        for f in data["findings"]:
            fx.validate_finding(f)

    def test_explicit_missing_tool_errors(self):
        original = sx.find_tool
        sx.find_tool = lambda name: None
        try:
            code, stdout = run(["scan", "--repo", str(self.repo), "--out", str(self.out), "--tool", "gitleaks"])
        finally:
            sx.find_tool = original
        self.assertEqual(code, 2)
        self.assertFalse(self.out.exists())


class MaskTests(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(sx.mask("abcdefghijkl"), "abcd****")
        self.assertEqual(sx.mask("abcdefgh"), "ab****")
        self.assertEqual(sx.mask("ab12c"), "a****")
        self.assertEqual(sx.mask("ab"), "****")
        self.assertEqual(sx.mask(""), "****")


if __name__ == "__main__":
    unittest.main()
