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
import memory as mx  # noqa: E402
from test_findings import NOW, raw  # noqa: E402

LATER = "2026-12-01T10:00:00Z"
# Built at runtime so this source file never holds a full secret literal.
SECRET_VALUE = "S3cr3t" + "Valu3" + "Zq9wX"

APP = "\n".join([
    "const express = require('express');",
    "const db = require('./db');",
    "const app = express();",
    "",
    "app.get('/orders', (req, res) => {",
    "  const q = 'SELECT * FROM orders WHERE id = ' + req.query.id;",
    "  db.query(q).then((rows) => res.json(rows));",
    "});",
    "",
    "app.get('/health', (req, res) => res.send('ok'));",
    "",
    "module.exports = app;",
]) + "\n"
UTIL = "\n".join([
    "const crypto = require('crypto');",
    "",
    "function token() {",
    "  return Math.random().toString(36);",
    "}",
    "",
    "module.exports = { token };",
]) + "\n"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def write(repo, rel, text):
    p = Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def commit(repo, message="change"):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", message)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mx.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def merge_cli(*argv):
    with contextlib.redirect_stdout(io.StringIO()):
        return fx.main(list(argv))


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data), encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.repo = Path(self._tmp.name)
        self.state = self.repo / ".owasp-sentinel"
        self.memory = self.state / "memory.json"
        git(self.repo, "init", "-q", "-b", "main")
        write(self.repo, "src/app.js", APP)
        write(self.repo, "src/util.js", UTIL)
        write(self.repo, ".gitignore", "node_modules/\n")
        commit(self.repo, "init")

    def tearDown(self):
        self._tmp.cleanup()

    def cli(self, cmd, *args):
        code, out, err = run(cmd, "--repo", str(self.repo), "--now", NOW, *args)
        self.assertEqual(code, 0, err)
        return json.loads(out) if out.strip().startswith("{") else out

    def path(self, rel):
        return str(self.state / rel)

    def record(self, findings_store, raw_findings=(), verified=None, *extra):
        store_path = self.path("findings.json")
        write_json(store_path, findings_store)
        raw_path = self.path("raw/all.json")
        write_json(raw_path, {"findings": list(raw_findings)})
        ver_path = self.path("verified.json")
        write_json(ver_path, verified or {"confirmed": [], "rejected": []})
        return self.cli("record", "--findings", store_path, "--raw", raw_path, "--verified", ver_path, *extra)

    def baseline(self):
        """Scan 1: one confirmed SQLi, one latent weak token, one rejected finding."""
        store = fx.load_store("missing.json")
        sqli = raw("A05-P001", file="src/app.js", line=6)
        weak = raw("A04-P001", category="A04", file="src/util.js", line=4, severity="high")
        fx.merge(store, [sqli, dict(weak, severity="low", confidence="medium", latent=True)],
                 [{"id": "A05-P002", "reason": "health check is static"}], now=NOW)
        rejected_raw = raw("A05-P002", file="src/app.js", line=10)
        self.record(store, [sqli, weak, rejected_raw], {"confirmed": [], "rejected": [{"id": "A05-P002", "reason": "health check is static"}]})
        return store


class PlanTests(Base):
    def test_full_when_no_memory(self):
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertIn("no memory", plan["reason"])
        self.assertEqual(plan["total"], 3)

    def test_full_when_requested(self):
        self.baseline()
        plan = self.cli("plan", "--full")
        self.assertFalse(plan["incremental"])
        self.assertIn("--full", plan["reason"])

    def test_full_when_policy_version_changes(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["policyVersion"] = "0"
        write_json(self.memory, mem)
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertIn("policy", plan["reason"])

    def test_full_when_plugin_minor_version_changes(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["pluginVersion"] = "0.1.9"
        write_json(self.memory, mem)
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertIn("plugin version", plan["reason"])

    def test_patch_version_change_stays_incremental(self):
        self.baseline()
        mem = read_json(self.memory)
        major, minor, _ = mx.plugin_version().split(".")
        mem["pluginVersion"] = f"{major}.{minor}.99"
        write_json(self.memory, mem)
        self.assertTrue(self.cli("plan")["incremental"])

    def test_full_when_categories_were_not_covered(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["categories"] = ["A01"]
        write_json(self.memory, mem)
        plan = self.cli("plan", "--categories", "A01,A05")
        self.assertFalse(plan["incremental"])
        self.assertIn("A05", plan["reason"])

    def test_detects_modified_added_deleted_and_untracked(self):
        self.baseline()
        write(self.repo, "src/app.js", APP + "// tail\n")
        write(self.repo, "src/new.js", "module.exports = 1;\n")
        (self.repo / "src" / "util.js").unlink()
        write(self.repo, "node_modules/x/index.js", "ignored by .gitignore\n")
        plan = self.cli("plan", "--out", self.path("plan.json"))
        self.assertTrue(plan["incremental"])
        self.assertEqual(plan["changed"], ["src/app.js"])
        self.assertEqual(plan["added"], ["src/new.js"])
        self.assertEqual(plan["deleted"], ["src/util.js"])
        self.assertEqual(plan["unchanged"], 1)
        self.assertEqual(plan["total"], 3)
        self.assertEqual(read_json(self.path("plan.json"))["changed"], ["src/app.js"])

    def test_nothing_changed(self):
        self.baseline()
        plan = self.cli("plan")
        self.assertTrue(plan["incremental"])
        self.assertEqual((plan["changed"], plan["added"], plan["deleted"]), ([], [], []))
        self.assertEqual(plan["unchanged"], plan["total"])

    def test_ignore_file_is_respected(self):
        write(self.repo, ".owasp-sentinelignore", "# generated\nvendor/\n**/*.min.js\nsrc/legacy/\n")
        write(self.repo, "vendor/lib.js", "x\n")
        write(self.repo, "web/a.min.js", "x\n")
        write(self.repo, "src/legacy/old.js", "x\n")
        write(self.repo, "src/legacyish.js", "x\n")
        hashes = mx.current_hashes(self.repo)
        self.assertNotIn("vendor/lib.js", hashes)
        self.assertNotIn("web/a.min.js", hashes)
        self.assertNotIn("src/legacy/old.js", hashes)
        self.assertIn("src/legacyish.js", hashes)
        self.assertIn("src/app.js", hashes)

    def test_glob_matching(self):
        pats = mx.parse_ignore("dist/\n*.snap\n/root.txt\nsrc/**/gen.js\n")
        self.assertTrue(mx.is_ignored("dist/a.js", pats))
        self.assertTrue(mx.is_ignored("pkg/dist/a.js", pats))
        self.assertFalse(mx.is_ignored("dist", pats))
        self.assertTrue(mx.is_ignored("a/b/c.snap", pats))
        self.assertTrue(mx.is_ignored("root.txt", pats))
        self.assertFalse(mx.is_ignored("sub/root.txt", pats))
        self.assertTrue(mx.is_ignored("src/gen.js", pats))
        self.assertTrue(mx.is_ignored("src/a/b/gen.js", pats))
        self.assertFalse(mx.is_ignored("lib/gen.js", pats))

    def test_env_files_and_state_dir_are_never_hashed(self):
        write(self.repo, ".env", "SECRET=x\n")
        commit(self.repo, "env")
        hashes = mx.current_hashes(self.repo)
        self.assertNotIn(".env", hashes)
        self.assertFalse(any(p.startswith(".owasp-sentinel/") for p in hashes))


class FingerprintTests(Base):
    def test_stable_when_lines_are_inserted_above(self):
        before = mx.fingerprint(raw("X", file="src/app.js", line=6), self.repo)
        write(self.repo, "src/app.js", "// header\n// another\n" + APP)
        after = mx.fingerprint(raw("X", file="src/app.js", line=8), self.repo)
        self.assertIsNotNone(before)
        self.assertEqual(before, after)

    def test_ignores_title_and_indentation(self):
        a = mx.fingerprint(raw("X", file="src/app.js", line=6, title="SQLi"), self.repo)
        write(self.repo, "src/app.js", APP.replace("  const q", "    const q"))
        b = mx.fingerprint(raw("Y", file="./src/app.js", line=6, title="Other wording"), self.repo)
        self.assertEqual(a, b)

    def test_changes_when_window_or_category_changes(self):
        base = mx.fingerprint(raw("X", file="src/app.js", line=6), self.repo)
        self.assertNotEqual(base, mx.fingerprint(raw("X", category="A01", file="src/app.js", line=6), self.repo))
        write(self.repo, "src/app.js", APP.replace("req.query.id", "Number(req.query.id)"))
        self.assertNotEqual(base, mx.fingerprint(raw("X", file="src/app.js", line=6), self.repo))

    def test_null_line_hashes_whole_file_and_missing_file_is_none(self):
        whole = mx.fingerprint(raw("X", file="src/app.js", line=None), self.repo)
        self.assertIsNotNone(whole)
        self.assertNotEqual(whole, mx.fingerprint(raw("X", file="src/app.js", line=6), self.repo))
        self.assertIsNone(mx.fingerprint(raw("X", file="src/missing.js", line=1), self.repo))
        self.assertIsNone(mx.fingerprint(raw("X", file="../outside.js", line=1), self.repo))
        self.assertIsNone(mx.fingerprint(raw("X", file="src/app.js", line=999), self.repo))


class FilterTests(Base):
    def run_filter(self, raw_findings, with_plan=True):
        write_json(self.path("raw/a.json"), {"findings": raw_findings})
        args = ["--raw", self.path("raw/a.json"), "--out-needed", self.path("needed.json"),
                "--out-reused", self.path("reused.json")]
        if with_plan:
            self.cli("plan", "--out", self.path("plan.json"))
            args += ["--plan", self.path("plan.json")]
        summary = self.cli("filter", *args)
        return summary, read_json(self.path("needed.json")), read_json(self.path("reused.json"))

    def test_changed_files_send_every_finding_to_vote(self):
        self.baseline()
        shifted = "// a\n// b\n// c\n// d\n// e\n// f\n// g\n// h\n// i\n// j\n"
        write(self.repo, "src/app.js", shifted + APP)
        write(self.repo, "src/util.js", shifted + UTIL)
        summary, needed, reused = self.run_filter([
            raw("A05-P007", file="src/app.js", line=16, title="new wording"),
            raw("A05-P008", file="src/app.js", line=20),
            raw("A04-P003", category="A04", file="src/util.js", line=14),
        ])
        self.assertEqual(summary, {"needed": 3, "reusedConfirmed": 0, "reusedRejected": 0, "carried": 0})
        self.assertEqual([f["id"] for f in needed["findings"]], ["A05-P007", "A05-P008", "A04-P003"])
        self.assertEqual(reused, {"confirmed": [], "rejected": []})

    def test_changed_code_and_new_findings_are_needed(self):
        self.baseline()
        write(self.repo, "src/app.js", APP.replace("req.query.id", "req.params.id"))
        summary, needed, reused = self.run_filter([
            raw("A05-P001", file="src/app.js", line=6),
            raw("A01-P001", category="A01", file="src/util.js", line=4),
        ])
        self.assertEqual(summary["needed"], 2)
        self.assertEqual([f["id"] for f in needed["findings"]], ["A05-P001", "A01-P001"])
        self.assertEqual(reused, {"confirmed": [], "rejected": []})

    def test_known_findings_in_unchanged_files_are_left_to_carry(self):
        self.baseline()
        write(self.repo, "src/app.js", APP + "// tail\n")
        summary, needed, reused = self.run_filter([raw("A04-P009", category="A04", file="src/util.js", line=4)])
        self.assertEqual(summary, {"needed": 0, "reusedConfirmed": 0, "reusedRejected": 0, "carried": 1})
        self.assertEqual(reused["confirmed"], [])

    def test_full_plan_sends_everything_to_vote(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["policyVersion"] = "0"
        write_json(self.memory, mem)
        summary, needed, _ = self.run_filter([raw("A05-P001", file="src/app.js", line=6)])
        self.assertEqual(summary["needed"], 1)

    def test_links_to_carried_findings_are_remapped(self):
        self.baseline()
        write(self.repo, "src/app.js", APP + "// tail\n")
        _, needed, _ = self.run_filter([
            raw("A04-P009", category="A04", file="src/util.js", line=4),
            raw("A05-P002", file="src/app.js", line=7, related=[{"id": "A04-P009", "relation": "same-root-cause"}]),
        ])
        self.assertEqual(needed["findings"][0]["related"], [{"id": "A04-001", "relation": "same-root-cause"}])


class CarryTests(Base):
    def prepare(self):
        store = self.baseline()
        fx.accept(store, "A04-001", "internal tool", now=NOW)
        store["findings"].append(dict(raw("A01-001", category="A01", file="src/app.js", line=5), status="open", history=[]))
        write_json(self.path("archive/1/findings.json"), store)
        Path(self.path("findings.json")).unlink()
        return store

    def carry(self, new_store=None):
        if new_store is not None:
            write_json(self.path("findings.json"), new_store)
        self.cli("plan", "--out", self.path("plan.json"))
        return self.cli("carry", "--previous", self.path("archive/1/findings.json"),
                        "--findings", self.path("findings.json"), "--plan", self.path("plan.json"))

    def test_keeps_unchanged_and_skips_changed_files(self):
        self.prepare()
        write(self.repo, "src/app.js", APP + "// tail\n")
        out = self.carry()
        self.assertEqual(out["carried"], 1)
        store = read_json(self.path("findings.json"))
        self.assertEqual([f["id"] for f in store["findings"]], ["A04-001"])
        f = store["findings"][0]
        self.assertEqual(f["status"], "accepted-risk")
        self.assertEqual(f["history"][-1]["event"], "accepted-risk")
        self.assertTrue(f["latent"])
        self.assertTrue((self.state / ".gitignore").exists())

    def test_skips_deleted_files_and_id_collisions(self):
        self.prepare()
        (self.repo / "src" / "util.js").unlink()
        out = self.carry({"schemaVersion": 1, "findings": [dict(raw("A05-001", file="src/other.js"), status="open", history=[])], "rejected": []})
        self.assertEqual(out["carried"], 1)
        store = read_json(self.path("findings.json"))
        self.assertEqual([(f["id"], f["location"]["file"]) for f in store["findings"]],
                         [("A05-001", "src/other.js"), ("A01-001", "src/app.js")])

    def test_nothing_changed_carries_everything_and_rejections(self):
        self.prepare()
        out = self.carry()
        self.assertEqual(out["carried"], 3)
        store = read_json(self.path("findings.json"))
        self.assertEqual(sorted(f["id"] for f in store["findings"]), ["A01-001", "A04-001", "A05-001"])
        self.assertEqual([r["id"] for r in store["rejected"]], ["A05-P002"])

    def test_full_plan_carries_nothing(self):
        self.prepare()
        mem = read_json(self.memory)
        mem["policyVersion"] = "0"
        write_json(self.memory, mem)
        self.assertEqual(self.carry()["carried"], 0)


class RecordTests(Base):
    def test_records_decisions_and_metadata(self):
        self.baseline()
        mem = read_json(self.memory)
        self.assertEqual(mem["schemaVersion"], mx.SCHEMA_VERSION)
        self.assertEqual(mem["policyVersion"], mx.POLICY_VERSION)
        self.assertEqual(mem["pluginVersion"], mx.plugin_version())
        self.assertEqual(len(mem["revision"]), 40)
        self.assertEqual(set(mem["fileHashes"]), {".gitignore", "src/app.js", "src/util.js"})
        verdicts = sorted((d["category"], d["verdict"]) for d in mem["decisions"])
        self.assertEqual(verdicts, [("A04", "latent"), ("A05", "confirmed"), ("A05", "rejected")])
        confirmed = next(d for d in mem["decisions"] if d["verdict"] == "confirmed")
        self.assertEqual(confirmed["finding"]["id"], "A05-001")
        rejected = next(d for d in mem["decisions"] if d["verdict"] == "rejected")
        self.assertEqual(rejected["reason"], "health check is static")
        self.assertNotIn("finding", rejected)

    def test_replaces_decisions_and_drops_stale_ones(self):
        store = self.baseline()
        write(self.repo, "src/app.js", APP.replace("req.query.id", "req.params.id").replace("res.send('ok')", "res.send('up')"))
        store["findings"] = [f for f in store["findings"] if f["category"] != "A05"]
        store["rejected"] = []
        fixed = dict(raw("A05-P009", file="src/app.js", line=6, title="reworded"))
        new_store = json.loads(json.dumps(store))
        fx.merge(new_store, [fixed], now=LATER)
        self.record(new_store, [fixed])
        mem = read_json(self.memory)
        a05 = [d for d in mem["decisions"] if d["category"] == "A05"]
        self.assertEqual(len(a05), 1)
        self.assertEqual(a05[0]["finding"]["title"], "reworded")
        self.assertEqual(a05[0]["fingerprint"], mx.fingerprint(fixed, self.repo))
        self.assertEqual(sum(1 for d in mem["decisions"] if d["category"] == "A04"), 1)

    def test_fixed_findings_are_not_reused(self):
        store = self.baseline()
        store["findings"][0]["status"] = "fixed"
        self.record(store)
        cats = {(d["category"], d["verdict"]) for d in read_json(self.memory)["decisions"]}
        self.assertNotIn(("A05", "confirmed"), cats)

    def test_caps_decisions_keeping_newest(self):
        self.baseline()
        mem = read_json(self.memory)
        fp = mem["decisions"][0]
        mem["decisions"] += [dict(fp, at=f"2020-01-01T00:00:{i % 60:02d}Z") for i in range(mx.MAX_DECISIONS + 10)]
        write_json(self.memory, mem)
        self.record(fx.load_store("missing.json"))
        mem = read_json(self.memory)
        self.assertEqual(len(mem["decisions"]), mx.MAX_DECISIONS)
        self.assertTrue(any(d["at"] == NOW for d in mem["decisions"]))

    def test_no_secret_value_is_persisted(self):
        write(self.repo, "src/config.py", f'DB_PASSWORD = "{SECRET_VALUE}"\n')
        secret = raw("A04-S001", category="A04", file="src/config.py", line=1,
                     evidence=f"src/config.py:1 contains value {SECRET_VALUE[:4]}**** (masked)")
        store = fx.load_store("missing.json")
        fx.merge(store, [secret], now=NOW)
        self.record(store, [secret])
        text = self.memory.read_text(encoding="utf-8")
        self.assertIn("A04", text)
        self.assertNotIn(SECRET_VALUE, text)
        self.assertNotIn(SECRET_VALUE[4:], text)

    def test_memory_lives_in_self_ignored_state_dir(self):
        self.baseline()
        self.assertEqual((self.state / ".gitignore").read_text(encoding="utf-8"), "*\n")
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")


class ForgetAndFactsTests(Base):
    def test_forget_deletes_memory(self):
        self.baseline()
        self.cli("forget")
        self.assertFalse(self.memory.exists())
        self.assertFalse(self.cli("plan")["incremental"])

    def test_facts_get_filters_stale_items(self):
        facts = {"summary": "Express API with JWT auth", "items": [
            {"fact": "JWT verified in src/app.js middleware", "files": ["src/app.js"]},
            {"fact": "token() uses Math.random", "files": ["src/util.js"]},
            {"fact": "No GraphQL", "files": []},
        ]}
        write_json(self.path("facts-in.json"), facts)
        self.cli("facts", "--set", self.path("facts-in.json"))
        write(self.repo, "src/util.js", UTIL + "// changed\n")
        out = self.cli("facts", "--get")
        self.assertEqual(out["summary"], "Express API with JWT auth")
        self.assertEqual([i["fact"] for i in out["items"]], ["JWT verified in src/app.js middleware", "No GraphQL"])
        self.assertEqual([i["fact"] for i in out["stale"]], ["token() uses Math.random"])

    def test_facts_survive_record(self):
        write_json(self.path("facts-in.json"), {"summary": "s", "items": []})
        self.cli("facts", "--set", self.path("facts-in.json"))
        self.baseline()
        self.assertEqual(self.cli("facts", "--get")["summary"], "s")


class EndToEndTests(Base):
    def test_two_scans_reuse_unchanged_work(self):
        # Scan 1: full.
        plan = self.cli("plan", "--out", self.path("plan.json"))
        self.assertFalse(plan["incremental"])
        scan1 = [raw("A05-P001", file="src/app.js", line=6), raw("A04-P001", category="A04", file="src/util.js", line=4),
                 raw("A05-P002", file="src/app.js", line=10)]
        write_json(self.path("raw/A05.json"), {"findings": [scan1[0], scan1[2]]})
        write_json(self.path("raw/A04.json"), {"findings": [scan1[1]]})
        self.cli("filter", "--raw", self.path("raw/A05.json"), self.path("raw/A04.json"), "--plan", self.path("plan.json"),
                 "--out-needed", self.path("needed.json"), "--out-reused", self.path("reused.json"))
        self.assertEqual(len(read_json(self.path("needed.json"))["findings"]), 3)
        verified1 = {"confirmed": [dict(scan1[0], verification={"confirmed": 2, "votes": 2}), dict(scan1[1], verification={"confirmed": 2, "votes": 2})],
                     "rejected": [{"id": "A05-P002", "reason": "static route"}]}
        write_json(self.path("verified.json"), verified1)
        self.assertEqual(merge_cli(*["--findings", self.path("findings.json"), "--now", NOW, "merge", "--input", self.path("verified.json")]), 0)
        self.cli("record", "--findings", self.path("findings.json"), "--raw", self.path("raw/A05.json"), self.path("raw/A04.json"),
                 "--verified", self.path("verified.json"), "--categories", "A04,A05")

        # Scan 2: only util.js changed (lines inserted above the finding, plus a new weakness).
        write(self.repo, "src/util.js", "'use strict';\n" + UTIL + "function id() { return Math.random(); }\n")
        commit(self.repo, "edit util")
        archive = self.state / "archive" / "1"
        archive.mkdir(parents=True)
        (self.state / "findings.json").rename(archive / "findings.json")
        plan = self.cli("plan", "--categories", "A04,A05", "--out", self.path("plan.json"))
        self.assertTrue(plan["incremental"])
        self.assertEqual((plan["changed"], plan["added"], plan["deleted"]), (["src/util.js"], [], []))
        scan2 = [raw("A04-P001", category="A04", file="src/util.js", line=5, title="Weak RNG (reworded)"),
                 raw("A04-P002", category="A04", file="src/util.js", line=9)]
        write_json(self.path("raw2/A04.json"), {"findings": scan2})
        summary = self.cli("filter", "--raw", self.path("raw2/A04.json"), "--plan", self.path("plan.json"),
                           "--out-needed", self.path("needed.json"), "--out-reused", self.path("reused.json"))
        self.assertEqual(summary, {"needed": 2, "reusedConfirmed": 0, "reusedRejected": 0, "carried": 0})
        self.assertEqual([f["id"] for f in read_json(self.path("needed.json"))["findings"]], ["A04-P001", "A04-P002"])

        carried = self.cli("carry", "--previous", str(archive / "findings.json"), "--findings", self.path("findings.json"),
                           "--plan", self.path("plan.json"))
        self.assertEqual(carried["carried"], 1)
        self.assertEqual(merge_cli(*["--findings", self.path("findings.json"), "--now", LATER, "merge", "--input",
                                  self.path("reused.json"), "--keep-status"]), 0)
        verified2 = {"confirmed": [dict(f, verification={"confirmed": 2, "votes": 2}) for f in scan2], "rejected": []}
        write_json(self.path("verified.json"), verified2)
        self.assertEqual(merge_cli(*["--findings", self.path("findings.json"), "--now", LATER, "merge", "--input", self.path("verified.json")]), 0)
        self.cli("record", "--findings", self.path("findings.json"), "--raw", self.path("raw2/A04.json"),
                 "--verified", self.path("verified.json"), self.path("reused.json"), "--categories", "A04,A05")

        store = read_json(self.path("findings.json"))
        got = sorted((f["id"], f["location"]["file"], f["location"]["line"], f["status"]) for f in store["findings"])
        self.assertEqual(got, [("A04-001", "src/util.js", 5, "open"), ("A04-002", "src/util.js", 9, "open"),
                               ("A05-001", "src/app.js", 6, "open")])
        self.assertEqual(store["rejected"], [{"id": "A05-P002", "reason": "reused: static route", "at": NOW}])
        self.assertTrue(self.cli("plan", "--categories", "A04,A05")["incremental"])
        self.assertEqual(self.cli("plan")["unchanged"], 3)


ADMIN = "\n".join([
    "const express = require('express');",
    "const router = express.Router();",
    "router.use(requireAdmin);",
] + [f"// note {i}" for i in range(4, 13)] + [
    "router.get('/users', (req, res) => db.all('SELECT * FROM users WHERE ' + req.query.filter));",
] + [f"// tail {i}" for i in range(14, 20)]) + "\n"
GUARD = "\n".join(["function requireAdmin(req, res, next) {", "  if (!req.user.admin) return res.sendStatus(403);",
                   "  next();", "}", "module.exports = { requireAdmin };"]) + "\n"


class Flow(Base):
    """Runs the SKILL.md memory flow; every needed finding is confirmed unless its id is in `rejected`."""

    def scan(self, raw_findings, rejected=None, full=False):
        rejected = rejected or {}
        previous = None
        if (self.state / "findings.json").exists():
            n = len(list((self.state / "archive").glob("*"))) if (self.state / "archive").exists() else 0
            previous = self.state / "archive" / str(n + 1) / "findings.json"
            previous.parent.mkdir(parents=True)
            (self.state / "findings.json").rename(previous)
        plan = self.cli("plan", "--out", self.path("plan.json"), *(["--full"] if full else []))
        write_json(self.path("raw/r.json"), {"findings": list(raw_findings)})
        summary = self.cli("filter", "--raw", self.path("raw/r.json"), "--plan", self.path("plan.json"),
                           "--out-needed", self.path("needed.json"), "--out-reused", self.path("reused.json"))
        carried = None
        if previous:
            carried = self.cli("carry", "--previous", str(previous), "--findings", self.path("findings.json"),
                               "--plan", self.path("plan.json"), "--needed", self.path("needed.json"),
                               "--reused", self.path("reused.json"))
        self.assertEqual(merge_cli("--findings", self.path("findings.json"), "--now", NOW, "merge", "--input",
                                   self.path("reused.json"), "--keep-status"), 0)
        needed = read_json(self.path("needed.json"))["findings"]
        verified = {"confirmed": [dict(f, verification={"confirmed": 2, "votes": 2}) for f in needed if f["id"] not in rejected],
                    "rejected": [{"id": f["id"], "reason": rejected[f["id"]]} for f in needed if f["id"] in rejected]}
        write_json(self.path("verified.json"), verified)
        self.assertEqual(merge_cli("--findings", self.path("findings.json"), "--now", NOW, "merge", "--input",
                                   self.path("verified.json")), 0)
        self.cli("record", "--findings", self.path("findings.json"), "--raw", self.path("raw/r.json"),
                 "--verified", self.path("verified.json"), self.path("reused.json"), "--plan", self.path("plan.json"))
        return {"plan": plan, "filter": summary, "carry": carried, "store": read_json(self.path("findings.json"))}


class SoundnessTests(Flow):
    def test_b1_changed_file_reuses_no_rejection_when_guard_outside_window_is_removed(self):
        write(self.repo, "src/admin.js", ADMIN)
        commit(self.repo, "admin")
        self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)], rejected={"A01-P001": "guarded by requireAdmin"})
        write(self.repo, "src/admin.js", ADMIN.replace("router.use(requireAdmin);\n", ""))
        self.assertEqual(self.cli("plan")["changed"], ["src/admin.js"])
        out = self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=12)])
        self.assertEqual(out["filter"]["needed"], 1)
        self.assertEqual([f["location"]["line"] for f in out["store"]["findings"]], [12])
        self.assertEqual(out["store"]["rejected"], [])

    def test_b1_changed_file_reuses_no_confirmed_decision(self):
        write(self.repo, "src/admin.js", ADMIN)
        commit(self.repo, "admin")
        self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)])
        write(self.repo, "src/admin.js", "// edited\n" + ADMIN)
        out = self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=14)])
        self.assertEqual(out["filter"], {"needed": 1, "reusedConfirmed": 0, "reusedRejected": 0, "carried": 0})

    def test_b2_cross_file_regression_in_unchanged_file_is_voted_again(self):
        write(self.repo, "src/guard.js", GUARD)
        write(self.repo, "src/admin.js", ADMIN)
        commit(self.repo, "admin")
        self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)], rejected={"A01-P001": "guard.js blocks non-admins"})
        write(self.repo, "src/guard.js", GUARD.replace("  if (!req.user.admin) return res.sendStatus(403);\n", ""))
        out = self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)])
        self.assertEqual(out["plan"]["changed"], ["src/guard.js"])
        self.assertEqual(out["filter"]["needed"], 1)
        self.assertEqual(out["filter"]["carried"], 0)
        self.assertEqual([(f["id"], f["location"]["file"]) for f in out["store"]["findings"]], [("A01-001", "src/admin.js")])
        self.assertEqual(out["store"]["rejected"], [])
        self.assertEqual(out["carry"]["carriedRejected"], 0)

    def test_b2_carry_skips_previous_findings_voted_again(self):
        write(self.repo, "src/guard.js", GUARD)
        write(self.repo, "src/admin.js", ADMIN)
        commit(self.repo, "admin")
        self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)])
        mem = read_json(self.memory)
        mem["decisions"] = []
        write_json(self.memory, mem)
        write(self.repo, "src/guard.js", GUARD + "// edited\n")
        out = self.scan([raw("A01-P001", category="A01", file="src/admin.js", line=13)])
        self.assertEqual(out["filter"]["needed"], 1)
        self.assertEqual(len(out["store"]["findings"]), 1)

    def test_b3_ids_stay_unique_after_full_scan_reuses_an_id(self):
        body = "\n".join(["const db = require('./db');", "db.query('SELECT ' + input);"] + [f"// line {i}" for i in range(3, 12)]) + "\n"
        write(self.repo, "src/x.js", body)
        write(self.repo, "src/y.js", body.replace("input", "other"))
        commit(self.repo, "xy")
        self.assertEqual([f["id"] for f in self.scan([raw("A05-P001", file="src/x.js", line=2)])["store"]["findings"]], ["A05-001"])
        out = self.scan([raw("A05-P001", file="src/y.js", line=2)], full=True)
        self.assertEqual([(f["id"], f["location"]["file"]) for f in out["store"]["findings"]], [("A05-001", "src/y.js")])
        write(self.repo, "src/x.js", body + "// edited\n")
        write(self.repo, "src/y.js", body.replace("input", "other") + "// edited\n")
        out = self.scan([raw("A05-P001", file="src/x.js", line=2), raw("A05-P002", file="src/y.js", line=2)])
        ids = [f["id"] for f in out["store"]["findings"]]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        stored = [d["finding"]["id"] for d in read_json(self.memory)["decisions"] if d.get("finding")]
        self.assertEqual(len(stored), len(set(stored)))

    def test_b3_record_drops_decision_whose_finding_id_collides(self):
        store = self.baseline()
        mem = read_json(self.memory)
        clash = raw("A05-001", file="src/util.js", line=4)
        mem["decisions"].append(mx._decision(clash, mx.fingerprint(clash, self.repo), "confirmed", "2026-01-01T00:00:00Z"))
        write_json(self.memory, mem)
        self.record(store)
        owners = [d["file"] for d in read_json(self.memory)["decisions"] if (d.get("finding") or {}).get("id") == "A05-001"]
        self.assertEqual(owners, ["src/app.js"])


class SafetyNetTests(Flow):
    def test_full_after_max_incremental_scans(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["incrementalScans"] = mx.MAX_INCREMENTAL_SCANS
        write_json(self.memory, mem)
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertIn("incremental scans since the last full scan", plan["reason"])

    def test_full_when_last_full_scan_is_too_old(self):
        self.baseline()
        mem = read_json(self.memory)
        mem["lastFullScanAt"] = "2026-10-01T10:00:00Z"
        write_json(self.memory, mem)
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertIn("days", plan["reason"])

    def test_record_counts_incremental_scans_and_resets_on_full(self):
        self.scan([])
        mem = read_json(self.memory)
        self.assertEqual((mem["incrementalScans"], mem["lastFullScanAt"]), (0, NOW))
        self.scan([])
        self.scan([])
        self.assertEqual(read_json(self.memory)["incrementalScans"], 2)
        self.scan([], full=True)
        self.assertEqual(read_json(self.memory)["incrementalScans"], 0)


class InvalidMemoryTests(Base):
    def corrupt(self, **fields):
        self.baseline()
        mem = read_json(self.memory)
        mem.update(fields)
        write_json(self.memory, mem)

    def test_empty_file_hashes_with_files_forces_full(self):
        self.corrupt(fileHashes={})
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertNotEqual(plan["reason"], "nothing changed")

    def test_file_hashes_string_is_invalid_not_a_crash(self):
        self.corrupt(fileHashes="abc")
        plan = self.cli("plan")
        self.assertFalse(plan["incremental"])
        self.assertTrue(plan["reason"].startswith("memory invalid: "), plan["reason"])

    def test_decisions_string_is_invalid_not_a_crash(self):
        self.corrupt(decisions="zz")
        write_json(self.path("raw/a.json"), {"findings": [raw("A05-P001", file="src/app.js", line=6)]})
        summary = self.cli("filter", "--raw", self.path("raw/a.json"), "--out-needed", self.path("needed.json"),
                           "--out-reused", self.path("reused.json"))
        self.assertEqual(summary["needed"], 1)
        self.assertTrue(self.cli("plan")["reason"].startswith("memory invalid: "))

    def test_categories_null_is_invalid_not_a_crash(self):
        self.corrupt(categories=None)
        plan = self.cli("plan", "--categories", "A05")
        self.assertFalse(plan["incremental"])
        self.assertTrue(plan["reason"].startswith("memory invalid: "), plan["reason"])

    def test_record_over_invalid_memory_starts_fresh(self):
        self.corrupt(decisions=[{"verdict": "confirmed"}])
        self.record(fx.load_store("missing.json"))
        self.assertEqual(read_json(self.memory)["decisions"], [])


class IgnoreRulesTests(Base):
    def test_star_does_not_cross_slash(self):
        rules = mx.parse_ignore("src/*.js\n")
        self.assertTrue(mx.is_ignored("src/a.js", rules))
        self.assertFalse(mx.is_ignored("src/sub/b.js", rules))

    def test_double_star_dir_matches_nested(self):
        rules = mx.parse_ignore("**/fixtures/\n")
        self.assertTrue(mx.is_ignored("fixtures/a.json", rules))
        self.assertTrue(mx.is_ignored("a/b/fixtures/c/d.json", rules))
        self.assertFalse(mx.is_ignored("a/fixtures", rules))

    def test_negation_reincludes_last_match_wins(self):
        rules = mx.parse_ignore("# comment\n\nsrc/*.js\n!src/keep.js\n")
        self.assertTrue(mx.is_ignored("src/a.js", rules))
        self.assertFalse(mx.is_ignored("src/keep.js", rules))

    def test_memory_plan_and_secret_scan_agree(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("owasp_secrets_mem", ROOT / "plugins" / "owasp-sentinel" / "scripts" / "secret_scan.py")
        sx = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sx)
        key = "AKIA" + "Q3ZT7RWX" + "LMNB4KPD"
        write(self.repo, ".owasp-sentinelignore", "src/*.js\n!src/keep.js\n**/fixtures/\n")
        files = ["src/a.js", "src/keep.js", "src/sub/b.js", "lib/fixtures/deep/c.js", "lib/d.js"]
        for rel in files:
            write(self.repo, rel, f'const key = "{key}";\n')
        out = self.repo / ".owasp-sentinel" / "raw" / "secrets.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sx.main(["scan", "--repo", str(self.repo), "--out", str(out), "--tool", "builtin"]), 0)
        scanned = {f["location"]["file"] for f in read_json(out)["findings"]}
        self.assertEqual(scanned, {"src/keep.js", "src/sub/b.js", "lib/d.js"})
        self.assertEqual(set(mx.current_hashes(self.repo)) & set(files), scanned)


class SnapshotTests(Flow):
    def test_plan_file_holds_hashes_but_stdout_does_not(self):
        plan = self.cli("plan", "--out", self.path("plan.json"))
        self.assertNotIn("hashes", plan)
        self.assertEqual(read_json(self.path("plan.json"))["hashes"], mx.current_hashes(self.repo))

    def test_record_stores_plan_snapshot_so_mid_scan_edits_are_rescanned(self):
        self.cli("plan", "--out", self.path("plan.json"))
        write(self.repo, "src/util.js", UTIL + "// edited during the scan\n")
        write_json(self.path("findings.json"), fx.load_store("missing.json"))
        self.cli("record", "--findings", self.path("findings.json"), "--plan", self.path("plan.json"))
        self.assertEqual(self.cli("plan")["changed"], ["src/util.js"])

    def test_carry_skips_files_changed_during_scan(self):
        store = self.baseline()
        write_json(self.path("archive/1/findings.json"), store)
        self.cli("plan", "--out", self.path("plan.json"))
        write(self.repo, "src/util.js", UTIL + "// edited during the scan\n")
        out = self.cli("carry", "--previous", self.path("archive/1/findings.json"), "--findings", self.path("new.json"),
                       "--plan", self.path("plan.json"))
        self.assertEqual(out["changedDuringScan"], ["src/util.js"])
        self.assertEqual([f["location"]["file"] for f in read_json(self.path("new.json"))["findings"]], ["src/app.js"])


if __name__ == "__main__":
    unittest.main()
