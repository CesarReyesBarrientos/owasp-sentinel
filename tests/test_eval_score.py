import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "evals" / "fixtures" / "vuln-shop"
sys.path.insert(0, str(ROOT / "evals"))

import prepare as prep  # noqa: E402
import score as sc  # noqa: E402

EXPECTED = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
CATEGORIES = {f"A{n:02d}" for n in range(1, 11)}


def finding(fid, category, file, line, status="open", latent=None):
    f = {"id": fid, "category": category, "title": fid, "status": status, "location": {"file": file, "line": line}}
    if latent is not None:
        f["latent"] = latent
    return f


def perfect_findings():
    return [finding(f"F{n:02d}", i["category"], i["locations"][0]["file"], i["locations"][0]["lines"][0])
            for n, i in enumerate(EXPECTED["expected"])]


class FixtureConsistencyTests(unittest.TestCase):
    def lines(self, rel):
        return (FIXTURE / rel).read_text(encoding="utf-8").splitlines()

    def test_every_anchor_sits_inside_its_range(self):
        places = [(i["id"], p) for i in EXPECTED["expected"] for p in i["locations"]]
        places += [(d["id"], d) for d in EXPECTED["decoys"]]
        for item_id, place in places:
            start, end = place["lines"]
            with self.subTest(item=item_id, file=place["file"]):
                block = "\n".join(self.lines(place["file"])[start - 1:end])
                self.assertIn(place["anchor"], block)

    def test_all_ten_categories_are_planted(self):
        required = {i["category"] for i in EXPECTED["expected"] if not i.get("optional")}
        self.assertEqual(required, CATEGORIES)

    def test_ids_are_unique_and_categories_valid(self):
        ids = [i["id"] for i in EXPECTED["expected"]] + [d["id"] for d in EXPECTED["decoys"]]
        self.assertEqual(len(ids), len(set(ids)))
        for i in EXPECTED["expected"]:
            self.assertTrue({i["category"], *i.get("alsoAccept", [])} <= CATEGORIES)

    def test_fixture_source_has_no_hint_comments(self):
        hint = re.compile(r"(//|#|/\*).*(vuln|owasp|cwe|insecure|xss|inject|bug|todo|fixme)", re.I)
        for path in (FIXTURE / "src").rglob("*.js"):
            with self.subTest(file=path.name):
                self.assertIsNone(hint.search(path.read_text(encoding="utf-8")))

    def test_key_counts(self):
        items = EXPECTED["expected"]
        self.assertEqual(sum(1 for i in items if not i.get("optional")), 29)
        self.assertEqual(sum(1 for i in items if i.get("optional")), 8)
        self.assertEqual(len(EXPECTED["decoys"]), 7)
        self.assertEqual([i["id"] for i in items if i.get("latent")], ["V09"])

    def test_every_line_of_every_location_scores_as_its_own_item(self):
        for item in EXPECTED["expected"]:
            for place in item["locations"]:
                for line in range(place["lines"][0], place["lines"][1] + 1):
                    with self.subTest(item=item["id"], file=place["file"], line=line):
                        r = sc.score(EXPECTED, [finding("F1", item["category"], place["file"], line)])
                        self.assertEqual(list(r["matched"]), [item["id"]])
                        self.assertTrue(r["matched"][item["id"]]["categoryOk"])

    def test_decoys_sit_outside_the_tolerance_of_every_expected_range(self):
        tol = EXPECTED["lineTolerance"]
        for d in EXPECTED["decoys"]:
            for i in EXPECTED["expected"]:
                for place in i["locations"]:
                    if place["file"] != d["file"]:
                        continue
                    with self.subTest(decoy=d["id"], item=i["id"]):
                        gap = max(place["lines"][0] - d["lines"][1], d["lines"][0] - place["lines"][1])
                        self.assertGreater(gap, tol)

    def test_fixture_is_not_part_of_the_distributed_plugin(self):
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(market["plugins"][0]["source"], "./plugins/owasp-sentinel")


class ScoreTests(unittest.TestCase):
    def test_perfect_run(self):
        r = sc.score(EXPECTED, perfect_findings())
        self.assertEqual((r["recall"], r["found"], r["required"], r["optionalFound"]), (1.0, 29, 29, 8))
        self.assertEqual((r["decoyHits"], r["unexpected"], r["missed"], r["duplicates"]), ([], [], [], []))
        self.assertEqual(r["categoryAccuracy"], 1.0)
        self.assertEqual((r["latentCorrect"], r["latentExpected"], r["downgradedToLatent"]), (0, 1, []))

    def test_tolerance_alternate_location_and_also_accept(self):
        r = sc.score(EXPECTED, [
            finding("F1", "A01", "./src/routes/orders.js", 21),           # 2 lines past V01 range
            finding("F2", "A01", "src/routes/admin.js", 7),               # second location of V02
            finding("F3", "A08", "C:\\work\\vuln-shop\\src\\routes\\users.js", 16),  # V05 via alsoAccept, absolute path
            finding("F4", "A05", "src/routes/settings.js", 10),           # second location of V08 via alsoAccept
        ])
        self.assertEqual(set(r["matched"]), {"V01", "V02", "V05", "V08"})
        self.assertTrue(all(m["categoryOk"] for m in r["matched"].values()))

    def test_wrong_category_still_counts_but_lowers_accuracy(self):
        r = sc.score(EXPECTED, [finding("F1", "A02", "src/routes/orders.js", 9)])
        self.assertEqual(r["found"], 1)
        self.assertEqual(r["categoryAccuracy"], 0.0)

    def test_decoys_unexpected_duplicates_and_closed_findings(self):
        r = sc.score(EXPECTED, [
            finding("F1", "A04", "src/util/etag.js", 4),
            finding("F2", "A05", "src/routes/files.js", 14),
            finding("F3", "A05", "src/routes/orders.js", 9),
            finding("F4", "A05", "src/routes/orders.js", 10),
            finding("F5", "A02", "src/routes/checkout.js", 40),
            finding("F6", "A05", "src/routes/preview.js", 9, status="fixed"),
        ])
        self.assertEqual([d["decoy"] for d in r["decoyHits"]], ["D04", "D02"])
        self.assertEqual(r["duplicates"], [{"finding": "F4", "expected": "V14"}])
        self.assertEqual([u["finding"] for u in r["unexpected"]], ["F5"])
        self.assertNotIn("V15", r["matched"])
        self.assertEqual(r["precisionUpperBound"], round(1 / 4, 3))

    def test_close_findings_pick_the_nearest_item_first(self):
        r = sc.score(EXPECTED, [finding("F1", "A04", "src/auth.js", 5), finding("F2", "A04", "src/auth.js", 9)])
        self.assertEqual(r["matched"]["V12"]["finding"], "F1")
        self.assertEqual(r["matched"]["V11"]["finding"], "F2")

    def test_shared_lines_are_split_by_category(self):
        r = sc.score(EXPECTED, [
            finding("F1", "A01", "src/routes/users.js", 14),     # mass assignment
            finding("F2", "A05", "src/routes/users.js", 14),     # SQL injection through column names
            finding("F3", "A06", "src/routes/checkout.js", 10),  # client-side prices
            finding("F4", "A06", "src/routes/checkout.js", 12),  # order stored as paid
            finding("F5", "A01", "src/routes/admin.js", 12),     # role change without auth
            finding("F6", "A07", "src/auth.js", 22),             # tokens never expire
            finding("F7", "A07", "src/auth.js", 17),             # user enumeration
            finding("F8", "A10", "src/auth.js", 19),             # missing input checks
        ])
        got = {m["finding"]: item for item, m in r["matched"].items()}
        self.assertEqual(got, {"F1": "V05", "F2": "V28", "F3": "V16", "F4": "V29", "F5": "V27",
                               "F6": "V32", "F7": "V19", "F8": "V36"})
        self.assertEqual(r["duplicates"], [])

    def test_webhook_reported_twice_is_one_item_and_a_duplicate(self):
        r = sc.score(EXPECTED, [finding("F1", "A06", "src/routes/webhooks.js", 9),
                                finding("F2", "A08", "src/routes/webhooks.js", 10)])
        self.assertEqual(r["matched"]["V21"], {"finding": "F1", "categoryOk": True, "category": "A06", "latent": False})
        self.assertEqual(r["duplicates"], [{"finding": "F2", "expected": "V21"}])

    def test_latent_metrics(self):
        findings = perfect_findings()
        for f in findings:
            if f["location"]["file"] == "package.json" and f["location"]["line"] == 13:
                f["latent"] = True
        findings.append(finding("FX", "A05", "src/routes/orders.js", 9, latent=True))  # a duplicate is not listed
        findings[0]["latent"] = True  # V01 is not latent
        r = sc.score(EXPECTED, findings)
        self.assertEqual((r["latentCorrect"], r["latentExpected"]), (1, 1))
        self.assertTrue(r["matched"]["V09"]["latent"])
        self.assertEqual(r["downgradedToLatent"], [{"finding": "F00", "expected": "V01"}])
        self.assertIn("Latent: 1/1", sc.render(r))
        self.assertIn("F00 -> V01", sc.render(r))

    def test_empty_run(self):
        r = sc.score(EXPECTED, [])
        self.assertEqual((r["recall"], r["categoryAccuracy"], r["precisionUpperBound"]), (0.0, None, None))
        self.assertEqual(len(r["missed"]), 29)
        self.assertEqual((r["latentCorrect"], r["latentExpected"], r["downgradedToLatent"]), (0, 1, []))


class ScoreCliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sc.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_thresholds_gate_the_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "findings.json"
            store.write_text(json.dumps({"findings": [finding("F1", "A04", "src/util/etag.js", 4),
                                                      finding("F2", "A05", "src/routes/orders.js", 9)]}), encoding="utf-8")
            exp = str(FIXTURE / "expected.json")
            code, out, _ = self.run_cli("--expected", exp, "--findings", str(store), "--json", str(Path(tmp) / "r.json"))
            self.assertEqual(code, 0)
            self.assertIn("Recall: 1/29", out)
            self.assertIn("Latent: 0/1", out)
            self.assertEqual(json.loads((Path(tmp) / "r.json").read_text(encoding="utf-8"))["found"], 1)
            code, _, err = self.run_cli("--expected", exp, "--findings", str(store), "--min-recall", "0.5", "--max-decoy-hits", "0")
            self.assertEqual(code, 1)
            self.assertIn("recall", err)
            self.assertIn("decoy hits 1 > 0", err)

    def test_missing_file_is_exit_2(self):
        code, _, err = self.run_cli("--expected", "nope.json", "--findings", "nope.json")
        self.assertEqual(code, 2)
        self.assertIn("error", err)


@unittest.skipUnless(shutil.which("git"), "git is required")
class PrepareTests(unittest.TestCase):
    def run_prepare(self, dest, fixture="vuln-shop"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = prep.main(["--fixture", fixture, "--dest", str(dest)])
        return code, out.getvalue(), err.getvalue()

    def git(self, dest, *args):
        return subprocess.run(["git", "-C", str(dest), *args], capture_output=True, text=True, check=True).stdout

    def test_copies_fixture_without_the_key_into_a_committed_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "scan target"
            code, out, _ = self.run_prepare(dest)
            self.assertEqual(code, 0)
            self.assertTrue((dest / "src" / "routes" / "settings.js").is_file())
            self.assertTrue((dest / "package.json").is_file())
            self.assertFalse((dest / "expected.json").exists())
            self.assertEqual(self.git(dest, "rev-list", "--count", "HEAD").strip(), "1")
            self.assertEqual(self.git(dest, "status", "--porcelain"), "")
            self.assertEqual(self.git(dest, "rev-parse", "--abbrev-ref", "HEAD").strip(), "main")
            self.assertNotIn("expected.json", self.git(dest, "ls-files"))
            self.assertIn("/plugin marketplace add CesarReyesBarrientos/owasp-sentinel", out)
            self.assertIn("/plugin install owasp-sentinel@owasp-sentinel", out)
            self.assertIn("/owasp-sentinel:owasp-scan --yes", out)
            self.assertIn(str((dest / ".owasp-sentinel" / "findings.json").resolve()), out)
            self.assertIn("score.py", out)

    def test_accepts_an_existing_empty_dest(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = self.run_prepare(Path(tmp))
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "src" / "app.js").is_file())

    def test_refuses_a_non_empty_dest(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "keep.txt").write_text("x", encoding="utf-8")
            code, _, err = self.run_prepare(tmp)
            self.assertEqual(code, 2)
            self.assertIn("not empty", err)
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["keep.txt"])

    def test_unknown_fixture_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_prepare(Path(tmp) / "x", fixture="nope")
            self.assertEqual(code, 2)
            self.assertIn("unknown fixture", err)
            self.assertFalse((Path(tmp) / "x").exists())


if __name__ == "__main__":
    unittest.main()
