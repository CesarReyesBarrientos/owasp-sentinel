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
from test_findings import NOW, raw  # noqa: E402


def vote(fid, lens, verdict="confirmed", severity=None, evidence="src/a.js:10", **extra):
    v = {"id": fid, "lens": lens, "verdict": verdict, "reason": f"{lens} says {verdict}"}
    if verdict in ("confirmed", "latent"):
        v["evidence"] = evidence
    if severity:
        v["severity"] = severity
    v.update(extra)
    return v


class TallyTests(unittest.TestCase):
    def test_two_confirmations_keep_the_finding(self):
        out = fx.tally([raw("A05-P001")], [vote("A05-P001", "reachability"), vote("A05-P001", "defenses")])
        self.assertEqual([f["id"] for f in out["confirmed"]], ["A05-P001"])
        self.assertEqual(out["confirmed"][0]["verification"],
                         {"confirmed": 2, "latent": 0, "votes": 2, "lenses": ["reachability", "defenses"]})
        self.assertNotIn("latent", out["confirmed"][0])
        self.assertEqual(out["rejected"], [])
        self.assertEqual(out["needsVote"], [])

    def test_two_refutations_reject_with_reasons(self):
        out = fx.tally([raw("A05-P001")], [
            vote("A05-P001", "reachability", "false_positive"), vote("A05-P001", "defenses", "false_positive"),
        ])
        self.assertEqual(out["confirmed"], [])
        self.assertEqual(out["rejected"][0]["id"], "A05-P001")
        self.assertIn("reachability says false_positive", out["rejected"][0]["reason"])

    def test_split_vote_asks_for_the_missing_lens(self):
        out = fx.tally([raw("A05-P001")], [vote("A05-P001", "reachability"), vote("A05-P001", "defenses", "false_positive")])
        self.assertEqual(out["needsVote"], [{"id": "A05-P001", "missingLenses": ["impact"]}])
        self.assertEqual(out["confirmed"], [])

    def test_third_vote_settles_a_split(self):
        votes = [vote("A05-P001", "reachability"), vote("A05-P001", "defenses", "false_positive"), vote("A05-P001", "impact")]
        out = fx.tally([raw("A05-P001")], votes)
        self.assertEqual(out["confirmed"][0]["verification"]["confirmed"], 2)

    def test_unvoted_finding_needs_two_lenses(self):
        out = fx.tally([raw("A05-P001")], [])
        self.assertEqual(out["needsVote"], [{"id": "A05-P001", "missingLenses": ["reachability", "defenses", "impact"]}])

    def test_confirmation_without_file_line_counts_as_refutation(self):
        out = fx.tally([raw("A05-P001")], [
            vote("A05-P001", "reachability", evidence="looks bad"), vote("A05-P001", "defenses", evidence=""),
        ])
        self.assertEqual(out["confirmed"], [])
        self.assertIn("without a file:line citation", out["rejected"][0]["reason"])

    def test_severity_only_goes_down_using_median_of_confirmations(self):
        f = raw("A05-P001", severity="high")
        out = fx.tally([f], [vote("A05-P001", "reachability", severity="critical"), vote("A05-P001", "defenses", severity="critical")])
        self.assertEqual(out["confirmed"][0]["severity"], "high")
        out = fx.tally([f], [vote("A05-P001", "reachability", severity="high"), vote("A05-P001", "defenses", severity="low")])
        self.assertEqual(out["confirmed"][0]["severity"], "low")
        out = fx.tally([f], [
            vote("A05-P001", "reachability", severity="medium"), vote("A05-P001", "defenses", severity="low"),
            vote("A05-P001", "impact", severity="high"),
        ])
        self.assertEqual(out["confirmed"][0]["severity"], "medium")

    def test_non_unanimous_lowers_high_confidence(self):
        votes = [vote("A05-P001", "reachability"), vote("A05-P001", "defenses", "false_positive"), vote("A05-P001", "impact")]
        self.assertEqual(fx.tally([raw("A05-P001")], votes)["confirmed"][0]["confidence"], "medium")
        unanimous = [vote("A05-P001", "reachability"), vote("A05-P001", "defenses")]
        self.assertEqual(fx.tally([raw("A05-P001")], unanimous)["confirmed"][0]["confidence"], "high")

    def test_majority_duplicate_rejects_and_drops_links_to_rejected(self):
        findings = [raw("A05-P001"), raw("A10-P001", category="A10", related=[{"id": "A05-P002", "relation": "same-location"}]),
                    raw("A05-P002")]
        votes = [
            vote("A05-P001", "reachability"), vote("A05-P001", "defenses"),
            vote("A05-P002", "reachability", duplicateOf="A05-P001"), vote("A05-P002", "defenses", duplicateOf="A05-P001"),
            vote("A10-P001", "reachability", related=[{"id": "A05-P001", "relation": "same-location"}]),
            vote("A10-P001", "defenses"),
        ]
        out = fx.tally(findings, votes)
        self.assertEqual(sorted(f["id"] for f in out["confirmed"]), ["A05-P001", "A10-P001"])
        self.assertEqual(out["rejected"], [{"id": "A05-P002", "reason": "duplicate of A05-P001"}])
        a10 = next(f for f in out["confirmed"] if f["id"] == "A10-P001")
        self.assertEqual(a10["related"], [{"id": "A05-P001", "relation": "same-location"}])

    def test_two_latent_votes_keep_the_finding_as_low_latent(self):
        out = fx.tally([raw("A03-P001", category="A03", severity="high")],
                       [vote("A03-P001", "reachability", "latent"), vote("A03-P001", "defenses", "latent")])
        kept = out["confirmed"][0]
        self.assertEqual((kept["severity"], kept["latent"], kept["confidence"]), ("low", True, "medium"))
        self.assertEqual(kept["verification"], {"confirmed": 0, "latent": 2, "votes": 2, "lenses": ["reachability", "defenses"]})
        self.assertEqual((out["rejected"], out["needsVote"]), ([], []))

    def test_one_confirmed_and_one_latent_keep_it_latent_low(self):
        out = fx.tally([raw("A05-P001", severity="critical")],
                       [vote("A05-P001", "reachability", severity="critical"), vote("A05-P001", "defenses", "latent")])
        kept = out["confirmed"][0]
        self.assertEqual((kept["severity"], kept["latent"]), ("low", True))
        self.assertEqual(kept["verification"]["confirmed"], 1)
        self.assertEqual(kept["verification"]["latent"], 1)

    def test_two_confirmed_and_one_latent_stay_confirmed(self):
        out = fx.tally([raw("A05-P001", severity="high")], [
            vote("A05-P001", "reachability"), vote("A05-P001", "defenses", "latent"), vote("A05-P001", "impact"),
        ])
        kept = out["confirmed"][0]
        self.assertEqual(kept["severity"], "high")
        self.assertNotIn("latent", kept)
        self.assertEqual(kept["confidence"], "medium")
        self.assertEqual(kept["verification"], {"confirmed": 2, "latent": 1, "votes": 3,
                                                "lenses": ["reachability", "defenses", "impact"]})

    def test_latent_without_file_line_counts_as_refutation(self):
        out = fx.tally([raw("A05-P001")], [
            vote("A05-P001", "reachability", "latent", evidence="imported somewhere"),
            vote("A05-P001", "defenses", "false_positive"),
        ])
        self.assertEqual(out["confirmed"], [])
        self.assertEqual(out["rejected"][0]["id"], "A05-P001")
        self.assertIn("reachability: latent vote without a file:line citation", out["rejected"][0]["reason"])

    def test_one_latent_and_one_refutation_ask_for_the_third_lens(self):
        out = fx.tally([raw("A05-P001")], [vote("A05-P001", "reachability", "latent"), vote("A05-P001", "defenses", "false_positive")])
        self.assertEqual(out["needsVote"], [{"id": "A05-P001", "missingLenses": ["impact"]}])
        self.assertEqual((out["confirmed"], out["rejected"]), ([], []))

    def test_one_latent_and_two_refutations_reject(self):
        out = fx.tally([raw("A05-P001")], [
            vote("A05-P001", "reachability", "latent"), vote("A05-P001", "defenses", "false_positive"),
            vote("A05-P001", "impact", "false_positive"),
        ])
        self.assertEqual(out["confirmed"], [])
        self.assertEqual([r["id"] for r in out["rejected"]], ["A05-P001"])

    def test_duplicate_counts_latent_votes(self):
        findings = [raw("A05-P001"), raw("A05-P002")]
        votes = [
            vote("A05-P001", "reachability"), vote("A05-P001", "defenses"),
            vote("A05-P002", "reachability", "latent", duplicateOf="A05-P001"),
            vote("A05-P002", "defenses", duplicateOf="A05-P001"),
        ]
        out = fx.tally(findings, votes)
        self.assertEqual([f["id"] for f in out["confirmed"]], ["A05-P001"])
        self.assertEqual(out["rejected"], [{"id": "A05-P002", "reason": "duplicate of A05-P001"}])

    def test_latent_links_are_kept(self):
        findings = [raw("A05-P001"), raw("A05-P002")]
        votes = [
            vote("A05-P001", "reachability"), vote("A05-P001", "defenses"),
            vote("A05-P002", "reachability", "latent", related=[{"id": "A05-P001", "relation": "same-location"}]),
            vote("A05-P002", "defenses", "latent"),
        ]
        latent = next(f for f in fx.tally(findings, votes)["confirmed"] if f["id"] == "A05-P002")
        self.assertEqual(latent["related"], [{"id": "A05-P001", "relation": "same-location"}])

    def test_latent_finding_survives_merge(self):
        out = fx.tally([raw("A05-P001")], [vote("A05-P001", "reachability", "latent"), vote("A05-P001", "defenses", "latent")])
        store = fx.load_store("missing.json")
        fx.merge(store, out["confirmed"], now=NOW)
        self.assertTrue(store["findings"][0]["latent"])
        self.assertEqual(store["findings"][0]["severity"], "low")

    def test_merge_rejects_non_boolean_latent(self):
        with self.assertRaises(fx.FindingsError):
            fx.merge(fx.load_store("missing.json"), [raw("A05-P001", latent="yes")], now=NOW)

    def test_invalid_votes_are_errors(self):
        cases = [
            [vote("A05-P404", "reachability")],
            [vote("A05-P001", "vibes")],
            [vote("A05-P001", "reachability", "maybe")],
            [vote("A05-P001", "reachability", "Latent")],
            [vote("A05-P001", "reachability"), vote("A05-P001", "reachability")],
        ]
        for votes in cases:
            with self.subTest(votes=votes), self.assertRaises(fx.FindingsError):
                fx.tally([raw("A05-P001")], votes)

    def test_tally_output_merges_into_store(self):
        out = fx.tally([raw("A05-P001")], [vote("A05-P001", "reachability"), vote("A05-P001", "defenses")])
        store = fx.load_store("missing.json")
        fx.merge(store, out["confirmed"], out["rejected"], now=NOW)
        self.assertEqual(store["findings"][0]["id"], "A05-001")
        self.assertEqual(store["findings"][0]["verification"]["confirmed"], 2)


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fx.main(list(args))
    return code, out.getvalue(), err.getvalue()


class TallyCliTests(unittest.TestCase):
    def test_writes_verified_only_when_every_finding_is_settled(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "A05.json").write_text(json.dumps({"category": "A05", "findings": [raw("A05-P001"), raw("A05-P002")]}), encoding="utf-8")
            (d / "v1.json").write_text(json.dumps({"votes": [
                vote("A05-P001", "reachability"), vote("A05-P002", "reachability"),
            ]}), encoding="utf-8")
            (d / "v2.json").write_text(json.dumps({"votes": [
                vote("A05-P001", "defenses"), vote("A05-P002", "defenses", "false_positive"),
            ]}), encoding="utf-8")
            out_path = d / "verified.json"
            code, out, _ = run_cli("tally", "--raw", str(d / "A05.json"), "--votes", str(d / "v1.json"), str(d / "v2.json"),
                                   "--out", str(out_path))
            self.assertEqual(code, 0)
            summary = json.loads(out)
            self.assertFalse(summary["complete"])
            self.assertEqual(summary["needsVote"], [{"id": "A05-P002", "missingLenses": ["impact"]}])
            self.assertFalse(out_path.exists())

            (d / "v3.json").write_text(json.dumps([vote("A05-P002", "impact", "false_positive")]), encoding="utf-8")
            code, out, _ = run_cli("tally", "--raw", str(d / "A05.json"), "--votes", str(d / "v1.json"), str(d / "v2.json"),
                                   str(d / "v3.json"), "--out", str(out_path))
            summary = json.loads(out)
            self.assertTrue(summary["complete"])
            self.assertEqual((summary["confirmed"], summary["rejected"]), (1, 1))
            verified = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual([f["id"] for f in verified["confirmed"]], ["A05-P001"])


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


class StampTests(unittest.TestCase):
    def test_stamp_records_commit_branch_and_dirty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "main")
            git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "init")
            state = fx.stamp({}, str(repo), "full", now=NOW)
            rev = state["revision"]
            self.assertRegex(rev["commit"], r"^[0-9a-f]{40}$")
            self.assertEqual((rev["branch"], rev["dirty"], rev["scope"], rev["at"]), ("main", False, "full", NOW))
            self.assertRegex(rev["pluginVersion"], r"^\d+\.\d+\.\d+$")
            (repo / "new.txt").write_text("x", encoding="utf-8")
            self.assertTrue(fx.stamp({}, str(repo), "diff:main", now=NOW)["revision"]["dirty"])

    def test_stamp_outside_git_records_unknown_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            rev = fx.stamp({"language": "es"}, tmp, "full", now=NOW)
            self.assertIsNone(rev["revision"]["commit"])
            self.assertIsNone(rev["revision"]["dirty"])
            self.assertEqual(rev["language"], "es")

    def test_stamp_cli_preserves_existing_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "state.json").write_text(json.dumps({"language": "es", "categories": {"A01": {"status": "pending"}}}), encoding="utf-8")
            code, _, _ = run_cli("--now", NOW, "stamp", "--state", str(d / "state.json"), "--repo", tmp, "--scope", "full")
            self.assertEqual(code, 0)
            state = json.loads((d / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["language"], "es")
            self.assertEqual(state["categories"]["A01"], {"status": "pending"})
            self.assertEqual(state["revision"]["scope"], "full")


class CoverageReportTests(unittest.TestCase):
    def setUp(self):
        self.store = fx.load_store("missing.json")
        fx.merge(self.store, [dict(raw("A05-P001"), verification={"confirmed": 2, "votes": 3, "lenses": ["reachability", "defenses", "impact"]})],
                 [{"id": "A05-P002", "reason": "bound params"}], now=NOW)
        self.state = {
            "revision": {"commit": "a" * 40, "branch": "main", "dirty": True, "scope": "full", "pluginVersion": "0.2.0", "at": NOW},
            "categories": {
                "A01": {"status": "scanned", "model": "opus", "effort": "high", "coverage": "All 42 routes reviewed."},
                "A05": {"status": "scanned", "model": "sonnet", "effort": "high", "coverage": "GraphQL resolvers not reviewed."},
                "A07": {"status": "not-applicable", "reason": "No authentication."},
                "A03": {"status": "failed", "reason": "Scanner returned invalid JSON twice."},
            },
        }

    def test_report_shows_revision_coverage_and_gaps(self):
        md = fx.render_markdown(self.store, ("A07",), state=self.state)
        self.assertIn("## Scope and coverage", md)
        self.assertIn("`aaaaaaa` (main)", md)
        self.assertIn("uncommitted changes", md)
        self.assertIn("| A05 Injection | scanned | sonnet/high | GraphQL resolvers not reviewed. |", md)
        self.assertIn("| A03 Software Supply Chain Failures | failed | — | Scanner returned invalid JSON twice. |", md)
        self.assertIn("| A07 Authentication Failures | not-applicable | — | No authentication. |", md)
        self.assertIn("| A02 Security Misconfiguration | not scanned | — | — |", md)
        self.assertIn("1 confirmed by at least 2 of 3 verifiers; 1 rejected", md)
        self.assertIn("**Verification:** 2/3", md)

    def test_report_coverage_in_spanish(self):
        md = fx.render_markdown(self.store, ("A07",), lang="es", state=self.state)
        self.assertIn("## Alcance y cobertura", md)
        self.assertIn("cambios sin commit", md)
        self.assertIn("no escaneada", md)

    def test_reused_category_status_is_labelled_in_both_languages(self):
        self.state["categories"]["A09"] = {"status": "reused", "coverage": "No relevant changes since abc1234; previous results reused."}
        md = fx.render_markdown(self.store, ("A07",), state=self.state)
        self.assertIn("| A09 Security Logging & Alerting Failures | reused | — | No relevant changes since abc1234;", md)
        md = fx.render_markdown(self.store, ("A07",), lang="es", state=self.state)
        self.assertIn("| reutilizada | — |", md)

    def test_merge_keeps_accepted_risk_only_when_asked(self):
        reused = dict(raw("A05-004"), status="accepted-risk", history=[{"at": NOW, "event": "accepted-risk", "by": "user", "note": "ok"}])
        store = fx.load_store("missing.json")
        fx.merge(store, [reused], now=NOW)
        self.assertEqual(store["findings"][0]["status"], "open")
        store = fx.load_store("missing.json")
        fx.merge(store, [reused], now=NOW, keep_status=True)
        self.assertEqual((store["findings"][0]["id"], store["findings"][0]["status"]), ("A05-004", "accepted-risk"))
        store = fx.load_store("missing.json")
        fx.merge(store, [dict(raw("A05-P001"), status="fixed")], now=NOW, keep_status=True)
        self.assertEqual(store["findings"][0]["status"], "open")

    def test_report_without_state_has_no_coverage_section(self):
        self.assertNotIn("Scope and coverage", fx.render_markdown(self.store))


if __name__ == "__main__":
    unittest.main()
