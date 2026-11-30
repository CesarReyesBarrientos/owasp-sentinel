import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "owasp-sentinel"
sys.path.insert(0, str(PLUGIN / "scripts"))

import findings as fx  # noqa: E402

MODELS = {"haiku", "sonnet", "opus"}
EFFORTS = {"low", "medium", "high", "xhigh", "max"}
READ_ONLY_AGENTS = {"recon-mapper", "category-scanner", "finding-verifier", "impact-planner", "patch-reviewer"}


def frontmatter(path):
    text = path.read_text(encoding="utf-8")
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not match:
        raise AssertionError(f"{path} has no frontmatter")
    meta = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip().strip('"')
    return meta, text


class ManifestTests(unittest.TestCase):
    def test_marketplace_points_to_plugin(self):
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        entry = market["plugins"][0]
        self.assertTrue((ROOT / entry["source"]).joinpath(".claude-plugin", "plugin.json").exists())
        plugin = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], entry["name"])
        self.assertRegex(plugin["version"], r"^\d+\.\d+\.\d+$")


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.agents = {p.stem: frontmatter(p) for p in (PLUGIN / "agents").glob("*.md")}

    def test_expected_agents_exist(self):
        self.assertEqual(set(self.agents), READ_ONLY_AGENTS | {"fix-writer"})

    def test_frontmatter_has_valid_model_and_effort(self):
        for name, (meta, _) in self.agents.items():
            with self.subTest(agent=name):
                self.assertEqual(meta["name"], name)
                self.assertTrue(meta.get("description"))
                self.assertIn(meta.get("model"), MODELS)
                self.assertIn(meta.get("effort"), EFFORTS)

    def test_read_only_agents_cannot_edit(self):
        for name in READ_ONLY_AGENTS:
            tools = {t.strip() for t in self.agents[name][0]["tools"].split(",")}
            with self.subTest(agent=name):
                self.assertFalse(tools & {"Edit", "Write", "NotebookEdit"})

    def test_patch_reviewer_has_no_shell(self):
        tools = {t.strip() for t in self.agents["patch-reviewer"][0]["tools"].split(",")}
        self.assertNotIn("Bash", tools)

    def test_no_script_shadows_a_stdlib_module(self):
        stdlib = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else {"secrets", "json", "re"}
        for script in (PLUGIN / "scripts").glob("*.py"):
            with self.subTest(script=script.name):
                self.assertNotIn(script.stem, stdlib)

    def test_every_agent_receives_language(self):
        for name, (_, text) in self.agents.items():
            with self.subTest(agent=name):
                self.assertIn("`language`", text)


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.text = (PLUGIN / "references" / "model-routing.md").read_text(encoding="utf-8")

    def test_every_category_routed_with_valid_model_and_effort(self):
        for cat, name in fx.CATEGORIES.items():
            row = next((l for l in self.text.splitlines() if l.startswith(f"| {cat} ")), None)
            with self.subTest(category=cat):
                self.assertIsNotNone(row)
                cells = [c.strip() for c in row.strip("|").split("|")]
                self.assertIn(name, cells[0])
                self.assertIn(cells[2], MODELS)
                self.assertIn(cells[3], EFFORTS)

    def test_not_everything_uses_the_top_model(self):
        models = re.findall(r"\| (haiku|sonnet|opus) \| (?:low|medium|high) \|", self.text)
        self.assertGreater(len(set(models)), 2)
        self.assertLess(models.count("opus"), len(models) / 2)


class CategoryReferenceTests(unittest.TestCase):
    def test_each_category_has_a_playbook(self):
        for cat, name in fx.CATEGORIES.items():
            path = PLUGIN / "references" / "categories" / f"{cat}.md"
            with self.subTest(category=cat):
                text = path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith(f"# {cat}:2025 {name}"))
                for heading in ("## Typical CWEs", "## Common false positives", "## Fix guidance", "## Interacts with"):
                    self.assertIn(heading, text)

    def test_spanish_names_cover_every_category(self):
        self.assertEqual(set(fx.CATEGORIES_ES), set(fx.CATEGORIES))
        self.assertEqual(set(fx.LABELS["es"]), set(fx.LABELS["en"]))


class SkillTests(unittest.TestCase):
    def setUp(self):
        self.skills = {p.parent.name: frontmatter(p) for p in (PLUGIN / "skills").glob("*/SKILL.md")}

    def test_expected_skills(self):
        self.assertEqual(set(self.skills), {"owasp-scan", "owasp-fix", "owasp-report", "owasp-lang"})

    def test_skills_are_user_invoked_and_bilingual(self):
        for name, (meta, text) in self.skills.items():
            with self.subTest(skill=name):
                self.assertEqual(meta["name"], name)
                self.assertEqual(meta.get("disable-model-invocation"), "true")
                self.assertTrue("language.md" in text or "en|es" in text)

    def test_skills_resolve_paths_from_plugin_root(self):
        for name, (_, text) in self.skills.items():
            with self.subTest(skill=name):
                self.assertIn("${CLAUDE_PLUGIN_ROOT}", text)
                self.assertNotIn("../../", text)

    def test_scan_counts_votes_with_the_script(self):
        text = self.skills["owasp-scan"][1]
        for needle in ("findings.py\" tally", "findings.py\" stamp", "lens: reachability", "lens: defenses", "lens: impact", "coverage"):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_referenced_files_exist(self):
        for name, (_, text) in self.skills.items():
            for ref in re.findall(r"REFS/([\w\-/<>]+\.md)", text):
                if "<" in ref:
                    continue
                with self.subTest(skill=name, ref=ref):
                    self.assertTrue((PLUGIN / "references" / ref).exists())

    def test_agents_named_in_skills_exist(self):
        agents = {p.stem for p in (PLUGIN / "agents").glob("*.md")}
        for name, (_, text) in self.skills.items():
            for agent in re.findall(r"`([a-z]+-[a-z]+(?:-[a-z]+)?)`", text):
                if agent.endswith(("-mapper", "-scanner", "-verifier", "-planner", "-writer")):
                    with self.subTest(skill=name, agent=agent):
                        self.assertIn(agent, agents)


if __name__ == "__main__":
    unittest.main()
