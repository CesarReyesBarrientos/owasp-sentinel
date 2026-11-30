import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "evals" / "fixtures" / "vuln-shop"
sys.path.insert(0, str(ROOT / "evals"))

import score as sc  # noqa: E402

EXPECTED = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
CATEGORIES = {f"A{n:02d}" for n in range(1, 11)}


def finding(fid, category, file, line, status="open"):
    return {"id": fid, "category": category, "title": fid, "status": status, "location": {"file": file, "line": line}}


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

    def test_fixture_is_not_part_of_the_distributed_plugin(self):
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(market["plugins"][0]["source"], "./plugins/owasp-sentinel")


class ScoreTests(unittest.TestCase):
    def test_perfect_run(self):
        findings = [finding(f"F{n:02d}", i["category"], i["locations"][0]["file"], i["locations"][0]["lines"][0])
                    for n, i in enumerate(EXPECTED["expected"])]
        r = sc.score(EXPECTED, findings)
        self.assertEqual((r["recall"], r["found"], r["optionalFound"]), (1.0, 24, 2))
        self.assertEqual((r["decoyHits"], r["unexpected"], r["missed"]), ([], [], []))
        self.assertEqual(r["categoryAccuracy"], 1.0)

    def test_tolerance_alternate_location_and_also_accept(self):
        r = sc.score(EXPECTED, [
            finding("F1", "A01", "./src/routes/orders.js", 21),           # 2 lines past V01 range
            finding("F2", "A01", "src/routes/admin.js", 12),              # second location of V02
            finding("F3", "A05", "C:\\work\\vuln-shop\\src\\routes\\users.js", 15),  # V05 via alsoAccept, absolute path
        ])
        self.assertEqual(set(r["matched"]), {"V01", "V02", "V05"})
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
        r = sc.score(EXPECTED, [finding("F1", "A04", "src/auth.js", 5), finding("F2", "A04", "src/auth.js", 8)])
        self.assertEqual(r["matched"]["V12"]["finding"], "F1")
        self.assertEqual(r["matched"]["V11"]["finding"], "F2")

    def test_empty_run(self):
        r = sc.score(EXPECTED, [])
        self.assertEqual((r["recall"], r["categoryAccuracy"], r["precisionUpperBound"]), (0.0, None, None))
        self.assertEqual(len(r["missed"]), 24)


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
            self.assertIn("Recall: 1/24", out)
            self.assertEqual(json.loads((Path(tmp) / "r.json").read_text(encoding="utf-8"))["found"], 1)
            code, _, err = self.run_cli("--expected", exp, "--findings", str(store), "--min-recall", "0.5", "--max-decoy-hits", "0")
            self.assertEqual(code, 1)
            self.assertIn("recall", err)
            self.assertIn("decoy hits 1 > 0", err)

    def test_missing_file_is_exit_2(self):
        code, _, err = self.run_cli("--expected", "nope.json", "--findings", "nope.json")
        self.assertEqual(code, 2)
        self.assertIn("error", err)


if __name__ == "__main__":
    unittest.main()
