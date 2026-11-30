import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins" / "owasp-sentinel" / "scripts"))

import findings as fx  # noqa: E402

NOW = "2026-11-30T10:00:00Z"


def raw(pid, category="A05", severity="high", file="src/a.js", line=10, related=None, **extra):
    f = {
        "id": pid, "category": category, "title": f"Finding {pid}", "severity": severity,
        "confidence": "high", "cwe": ["CWE-89"], "location": {"file": file, "line": line, "symbol": "fn"},
        "evidence": "evidence", "exploit": "exploit", "fix": "fix", "related": related or [],
    }
    f.update(extra)
    return f


def empty_store():
    return fx.load_store("does-not-exist.json")


class MergeTests(unittest.TestCase):
    def test_assigns_sequential_ids_per_category(self):
        store = empty_store()
        mapping = fx.merge(store, [raw("A05-P001"), raw("A05-P002"), raw("A01-P001", category="A01")], now=NOW)
        self.assertEqual(mapping, {"A05-P001": "A05-001", "A05-P002": "A05-002", "A01-P001": "A01-001"})
        self.assertTrue(all(f["status"] == "open" for f in store["findings"]))

    def test_continues_numbering_after_existing_and_rejected_ids(self):
        store = empty_store()
        fx.merge(store, [raw("A05-P001")], now=NOW)
        store["rejected"].append({"id": "A05-007", "reason": "x"})
        mapping = fx.merge(store, [raw("A05-P009")], now=NOW)
        self.assertEqual(mapping["A05-P009"], "A05-008")

    def test_duplicate_final_ids_in_one_batch_get_fresh_ids(self):
        store = empty_store()
        fx.merge(store, [raw("A05-P001")], now=NOW)
        fx.merge(store, [raw("A05-P009"), raw("A05-002", file="src/x.js"), raw("A05-002", file="src/y.js")],
                 now=NOW, keep_status=True)
        ids = [f["id"] for f in store["findings"]]
        self.assertEqual(len(ids), 4)
        self.assertEqual(len(set(ids)), 4)

    def test_remaps_provisional_links_and_makes_them_symmetric(self):
        store = empty_store()
        fx.merge(store, [
            raw("A05-P001", related=[{"id": "A10-P001", "relation": "same-location"}]),
            raw("A10-P001", category="A10"),
        ], now=NOW)
        by_id = {f["id"]: f for f in store["findings"]}
        self.assertEqual(by_id["A05-001"]["related"], [{"id": "A10-001", "relation": "same-location"}])
        self.assertEqual(by_id["A10-001"]["related"], [{"id": "A05-001", "relation": "same-location"}])

    def test_fix_may_affect_links_stay_one_way(self):
        store = empty_store()
        fx.merge(store, [
            raw("A09-P001", category="A09", related=[{"id": "A04-P001", "relation": "fix-may-affect"}]),
            raw("A04-P001", category="A04"),
        ], now=NOW)
        by_id = {f["id"]: f for f in store["findings"]}
        self.assertEqual(by_id["A04-001"]["related"], [])

    def test_stores_rejected_with_reason(self):
        store = empty_store()
        fx.merge(store, [], [{"id": "A05-P003", "reason": "bound parameters"}], now=NOW)
        self.assertEqual(store["rejected"], [{"id": "A05-P003", "reason": "bound parameters", "at": NOW}])

    def test_rejects_invalid_findings(self):
        cases = [
            raw("A05-P001", category="A11"),
            raw("A05-P001", severity="urgent"),
            raw("A05-P001", related=[{"id": "A01-001", "relation": "friend"}]),
            {k: v for k, v in raw("A05-P001").items() if k != "fix"},
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(fx.FindingsError):
                fx.merge(empty_store(), [case], now=NOW)

    def test_invalid_batch_leaves_store_untouched(self):
        store = empty_store()
        with self.assertRaises(fx.FindingsError):
            fx.merge(store, [raw("A05-P001"), raw("A05-P002", severity="bad")], now=NOW)
        self.assertEqual(store["findings"], [])


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.store = empty_store()
        fx.merge(self.store, [
            raw("A01-P001", category="A01"), raw("A01-P002", category="A01"),
            raw("A05-P001"), raw("A10-P001", category="A10"),
        ], now=NOW)

    def status(self, fid):
        return next(f for f in self.store["findings"] if f["id"] == fid)

    def test_group_finding_fixed_and_side_effect_resolved(self):
        out = fx.update(self.store, {"updates": [
            {"id": "A01-001", "status": "fixed"}, {"id": "A01-002", "status": "fixed", "note": "same helper"},
        ]}, "G1", ["A01-001"], now=NOW)
        self.assertEqual(out["fixed"], ["A01-001"])
        self.assertEqual(out["resolved-by"], ["A01-002"])
        self.assertEqual(self.status("A01-002")["status"], "resolved-by")
        self.assertEqual(self.status("A01-002")["history"][-1], {"at": NOW, "event": "resolved-by", "by": "G1", "note": "same helper"})

    def test_moved_updates_location_and_keeps_open(self):
        out = fx.update(self.store, {"updates": [
            {"id": "A05-001", "status": "moved", "location": {"file": "src/repo.js", "line": 3}},
        ]}, "G1", ["A01-001"], now=NOW)
        f = self.status("A05-001")
        self.assertEqual(out["moved"], ["A05-001"])
        self.assertEqual(f["location"], {"file": "src/repo.js", "line": 3})
        self.assertEqual(f["status"], "open")
        self.assertIn("src/a.js:10 -> src/repo.js:3", f["history"][-1]["note"])

    def test_moved_without_location_is_an_error(self):
        with self.assertRaises(fx.FindingsError):
            fx.update(self.store, {"updates": [{"id": "A05-001", "status": "moved"}]}, "G1", [], now=NOW)

    def test_group_finding_still_open_is_fix_incomplete(self):
        out = fx.update(self.store, {"updates": [{"id": "A01-001", "status": "open"}]}, "G1", ["A01-001"], now=NOW)
        self.assertEqual(out["still-open"], ["A01-001"])
        self.assertEqual(self.status("A01-001")["status"], "open")
        self.assertEqual(self.status("A01-001")["history"][-1]["event"], "fix-incomplete")

    def test_previously_fixed_finding_reopens(self):
        fx.update(self.store, {"updates": [{"id": "A01-001", "status": "fixed"}]}, "G1", ["A01-001"], now=NOW)
        out = fx.update(self.store, {"updates": [{"id": "A01-001", "status": "open"}]}, "G2", ["A05-001"], now=NOW)
        self.assertEqual(out["reopened"], ["A01-001"])
        self.assertEqual(self.status("A01-001")["status"], "open")

    def test_introduced_findings_get_next_id_and_history(self):
        out = fx.update(self.store, {"updates": [], "introduced": [raw("A10-P001", category="A10", severity="medium")]},
                        "G1", ["A01-001"], now=NOW)
        self.assertEqual(out["introduced"], ["A10-002"])
        f = self.status("A10-002")
        self.assertEqual(f["status"], "introduced")
        self.assertEqual(f["history"], [{"at": NOW, "event": "introduced", "by": "G1", "note": ""}])
        self.assertNotIn("introducedBy", f)

    def test_unknown_id_and_bad_status_are_errors(self):
        with self.assertRaises(fx.FindingsError):
            fx.update(self.store, {"updates": [{"id": "A01-099", "status": "fixed"}]}, "G1", [], now=NOW)
        with self.assertRaises(fx.FindingsError):
            fx.update(self.store, {"updates": [{"id": "A01-001", "status": "gone"}]}, "G1", [], now=NOW)


class AcceptTests(unittest.TestCase):
    def test_accept_marks_risk_and_rejects_closed(self):
        store = empty_store()
        fx.merge(store, [raw("A05-P001")], now=NOW)
        fx.accept(store, "A05-001", "internal tool", now=NOW)
        self.assertEqual(store["findings"][0]["status"], "accepted-risk")
        with self.assertRaises(fx.FindingsError):
            fx.accept(store, "A05-001", "again", now=NOW)
        with self.assertRaises(fx.FindingsError):
            fx.accept(store, "A05-404", "missing", now=NOW)


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.store = empty_store()
        fx.merge(self.store, [
            raw("A05-P001", severity="medium"), raw("A05-P002", severity="critical", line=None),
            raw("A01-P001", category="A01", severity="low"),
        ], [{"id": "A05-P009", "reason": "false positive"}], now=NOW)
        fx.accept(self.store, "A01-001", "ok", now=NOW)

    def test_markdown_groups_by_category_sorted_by_severity(self):
        md = fx.render_markdown(self.store)
        self.assertIn("## A05 Injection", md)
        self.assertLess(md.index("### A05-002"), md.index("### A05-001"))
        self.assertIn("| A05 Injection | 1 | 0 | 1 | 0 | 2 | 0 |", md)
        self.assertNotIn("### A01-001", md)
        self.assertNotIn("Rejected by verification", md)

    def test_markdown_include_closed_shows_accepted_and_rejected(self):
        md = fx.render_markdown(self.store, include_closed=True)
        self.assertIn("### A01-001", md)
        self.assertIn("| A05-P009 | false positive |", md)

    def test_markdown_not_applicable(self):
        md = fx.render_markdown(self.store, not_applicable=("A07",))
        self.assertIn("| A07 Authentication Failures | — | — | — | — | not applicable | — |", md)

    def test_markdown_in_spanish(self):
        md = fx.render_markdown(self.store, not_applicable=("A07",), lang="es")
        self.assertIn("# Reporte OWASP Top 10:2025", md)
        self.assertIn("## A05 Inyección (Injection)", md)
        self.assertIn("**Cómo corregirlo:**", md)
        self.assertIn("no aplica", md)

    def test_summary_in_both_languages(self):
        self.assertIn("A05 Injection", fx.render_summary(self.store))
        es = fx.render_summary(self.store, ("A07",), lang="es")
        self.assertIn("A05 Inyección", es)
        self.assertIn("no aplica", es)

    def test_sarif_contains_only_active_findings(self):
        sarif = fx.render_sarif(self.store)
        results = sarif["runs"][0]["results"]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual([r["partialFingerprints"]["owaspSentinelId"] for r in results], ["A05-002", "A05-001"])
        self.assertEqual(results[0]["level"], "error")
        self.assertEqual(results[1]["level"], "warning")
        self.assertNotIn("region", results[0]["locations"][0]["physicalLocation"])
        self.assertEqual(results[1]["locations"][0]["physicalLocation"]["region"], {"startLine": 10})
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 10)


class LatentRenderTests(unittest.TestCase):
    def setUp(self):
        self.store = empty_store()
        fx.merge(self.store, [
            raw("A05-P001", severity="high"),
            raw("A03-P001", category="A03", severity="low", confidence="medium", latent=True,
                verification={"confirmed": 1, "latent": 1, "votes": 2, "lenses": ["reachability", "defenses"]}),
        ], now=NOW)

    def test_markdown_marks_latent_findings_in_english(self):
        md = fx.render_markdown(self.store)
        self.assertIn("| A03-001 | low (latent) | medium | open |", md)
        self.assertIn("**Latent:** present in shipped code but not exploitable today; fix as hardening.", md)
        self.assertIn("**Verification:** 2/2", md)
        self.assertIn("| A05-001 | high | high | open |", md)
        self.assertEqual(md.count("**Latent:**"), 1)

    def test_markdown_marks_latent_findings_in_spanish(self):
        md = fx.render_markdown(self.store, lang="es")
        self.assertIn("| A03-001 | baja (latente) | medium | open |", md)
        self.assertIn("**Latente:**", md)

    def test_summary_counts_latent_as_low(self):
        self.assertIn("| A03 Software Supply Chain Failures | 0 | 0 | 0 | 1 | 1 | 0 |", fx.render_markdown(self.store))
        line = next(l for l in fx.render_summary(self.store).splitlines() if l.startswith("A03"))
        self.assertEqual(line.split()[-5:], ["0", "0", "0", "1", "1"])

    def test_sarif_marks_latent_as_note(self):
        results = {r["partialFingerprints"]["owaspSentinelId"]: r for r in fx.render_sarif(self.store)["runs"][0]["results"]}
        latent = results["A03-001"]
        self.assertEqual(latent["level"], "note")
        self.assertEqual(latent["properties"]["security-severity"], "2.0")
        self.assertIn("latent", latent["properties"]["tags"])
        self.assertNotIn("latent", results["A05-001"]["properties"]["tags"])
        self.assertEqual(results["A05-001"]["properties"]["security-severity"], "8.0")

class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fx.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_merge_update_report_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            store, state = str(d / "findings.json"), str(d / "state.json")
            (d / "verified.json").write_text(json.dumps({"confirmed": [raw("A05-P001")], "rejected": []}), encoding="utf-8")
            code, out, _ = self.run_cli("--findings", store, "--now", NOW, "merge", "--input", str(d / "verified.json"))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["assigned"], {"A05-P001": "A05-001"})

            (d / "recheck.json").write_text(json.dumps({"updates": [{"id": "A05-001", "status": "fixed"}]}), encoding="utf-8")
            code, out, _ = self.run_cli("--findings", store, "--now", NOW, "update", "--input", str(d / "recheck.json"),
                                        "--group", "G1", "--group-findings", "A05-001")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["fixed"], ["A05-001"])

            code, _, _ = self.run_cli("set-language", "es", "--state", state)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(Path(state).read_text(encoding="utf-8"))["language"], "es")

            code, out, _ = self.run_cli("--findings", store, "report", "--out", str(d / "report.md"),
                                        "--sarif", str(d / "report.sarif"), "--state", state, "--include-closed")
            self.assertEqual(code, 0)
            self.assertIn("Inyección", out)
            self.assertIn("# Reporte OWASP Top 10:2025", (d / "report.md").read_text(encoding="utf-8"))
            self.assertEqual(json.loads((d / "report.sarif").read_text(encoding="utf-8"))["runs"][0]["results"], [])

            code, out, _ = self.run_cli("--findings", store, "report", "--out", str(d / "en.md"), "--state", state, "--lang", "en")
            self.assertIn("A05 Injection", out)

    def test_cli_reports_errors_with_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "bad.json").write_text(json.dumps({"confirmed": [raw("A05-P001", category="A99")]}), encoding="utf-8")
            code, _, err = self.run_cli("--findings", str(d / "f.json"), "merge", "--input", str(d / "bad.json"))
            self.assertEqual(code, 1)
            self.assertIn("unknown category A99", err)
            self.assertFalse((d / "f.json").exists())

    def test_saved_unsupported_language_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "state.json").write_text(json.dumps({"language": "fr"}), encoding="utf-8")
            code, _, err = self.run_cli("--findings", str(d / "f.json"), "report", "--out", str(d / "r.md"),
                                        "--state", str(d / "state.json"))
            self.assertEqual(code, 1)
            self.assertIn("unsupported language fr", err)


if __name__ == "__main__":
    unittest.main()
