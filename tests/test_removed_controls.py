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

import removed_controls as rc  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          capture_output=True, text=True)


def write(repo, rel, text):
    p = Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


ROUTES = """const express = require('express');
const router = express.Router();
router.use(requireAuth);
router.get('/admin', requireRole('admin'), listUsers);
router.post('/login', rateLimit({ max: 5 }), login);
const total = 1 + 2;
"""

VIEWS = """from django.contrib.auth.decorators import login_required

@login_required
def dashboard(request):
    return render(request, "d.html")
"""


class RemovedControlsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.repo = Path(self._tmp.name)
        git(self.repo, "init", "-q", "-b", "main")
        write(self.repo, "src/routes.js", ROUTES)
        write(self.repo, "app/views.py", VIEWS)
        commit(self.repo, "base")
        git(self.repo, "branch", "base")
        self.out = self.repo / ".owasp-sentinel" / "removed-controls.json"

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, base="base"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rc.main(["scan", "--repo", str(self.repo), "--base", base, "--out", str(self.out)])
        return code, out.getvalue()

    def leads(self):
        code, stdout = self.scan()
        self.assertEqual(code, 0, stdout)
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_removed_auth_middleware_is_a_lead(self):
        write(self.repo, "src/routes.js", ROUTES.replace("router.use(requireAuth);\n", ""))
        commit(self.repo, "drop auth")
        leads = self.leads()
        self.assertEqual(len(leads), 1)
        lead = leads[0]
        self.assertEqual(lead["file"], "src/routes.js")
        self.assertEqual(lead["removedLine"], 3)
        self.assertEqual(lead["text"], "router.use(requireAuth);")
        self.assertEqual(lead["marker"].lower(), "requireauth")
        self.assertEqual(lead["likelyCategory"], "A07")
        self.assertTrue((self.repo / ".owasp-sentinel" / ".gitignore").exists())

    def test_category_mapping_for_several_markers(self):
        write(self.repo, "src/routes.js", ROUTES.replace("requireRole('admin'), ", "").replace("rateLimit({ max: 5 }), ", ""))
        write(self.repo, "app/views.py", VIEWS.replace("@login_required\n", ""))
        commit(self.repo, "drop more")
        cats = {(l["file"], l["marker"].lower()): l["likelyCategory"] for l in self.leads()}
        self.assertEqual(cats[("src/routes.js", "requirerole")], "A01")
        self.assertIn(("app/views.py", "login_required"), cats)
        self.assertNotIn(("src/routes.js", "requireauth"), cats)
        self.assertEqual(len([k for k in cats if k[1] == "ratelimit"]), 1)

    def test_moved_control_in_same_file_is_ignored(self):
        moved = ROUTES.replace("router.use(requireAuth);\n", "").replace("const total = 1 + 2;\n",
                                                                       "const total = 1 + 2;\nrouter.use(requireAuth);\n")
        write(self.repo, "src/routes.js", moved)
        commit(self.repo, "move auth")
        self.assertEqual(self.leads(), [])

    def test_unrelated_removals_are_ignored(self):
        write(self.repo, "src/routes.js", ROUTES.replace("const total = 1 + 2;\n", ""))
        write(self.repo, "app/views.py", VIEWS.replace('    return render(request, "d.html")\n', "    return None\n"))
        commit(self.repo, "unrelated")
        self.assertEqual(self.leads(), [])

    def test_includes_working_tree_changes(self):
        write(self.repo, "app/views.py", VIEWS.replace("@login_required\n", ""))
        leads = self.leads()
        self.assertEqual([(l["file"], l["marker"].lower()) for l in leads], [("app/views.py", "login_required")])
        self.assertEqual(leads[0]["removedLine"], 3)

    def test_committed_change_then_working_tree_removal_is_netted(self):
        write(self.repo, "src/server.js", "const app = express();\napp.use(authenticate);\napp.listen(3000);\n")
        commit(self.repo, "server")
        git(self.repo, "branch", "-f", "base")
        write(self.repo, "src/server.js", "const app = express();\napp.use(authenticate());\napp.listen(3000);\n")
        commit(self.repo, "call it")
        write(self.repo, "src/server.js", "const app = express();\napp.listen(3000);\n")
        leads = self.leads()
        self.assertEqual([(l["file"], l["removedLine"], l["text"], l["against"]) for l in leads],
                         [("src/server.js", 2, "app.use(authenticate);", "base")])

    def test_laravel_middleware_arrays_are_markers(self):
        php = ("<?php\nRoute::get('/a', A::class)->middleware(['auth', 'verified']);\n"
               "Route::middleware(['auth:sanctum'])->group(function () {});\nRoute::get('/b', B::class);\n")
        write(self.repo, "routes/web.php", php)
        commit(self.repo, "routes")
        git(self.repo, "branch", "-f", "base")
        write(self.repo, "routes/web.php", "<?php\nRoute::get('/b', B::class);\n")
        leads = self.leads()
        self.assertEqual(sorted(l["removedLine"] for l in leads), [2, 3])
        self.assertTrue(all(l["likelyCategory"] == "A07" for l in leads))

    def test_paths_with_spaces_have_no_trailing_tab(self):
        write(self.repo, "my dir/srv.js", "router.use(requireAuth);\nconst x = 1;\n")
        commit(self.repo, "spaced")
        git(self.repo, "branch", "-f", "base")
        write(self.repo, "my dir/srv.js", "const x = 1;\n")
        self.assertEqual([l["file"] for l in self.leads()], ["my dir/srv.js"])

    def test_quoted_diff_paths_are_unescaped(self):
        diff = ('diff --git "a/q\\"x.js" "b/q\\"x.js"\n--- "a/q\\"x.js"\n+++ "b/q\\"x.js"\n'
                "@@ -4 +3,0 @@\n-router.use(requireAuth);\n")
        removed, _ = rc.parse_diff(diff, "base")
        self.assertEqual(removed, [('q"x.js', 4, "router.use(requireAuth);", "base")])

    def test_express_middleware_passed_by_name_is_a_marker(self):
        js = "app.use(auth);\nrouter.get('/x', verifyToken, h);\nrouter.get('/y', checkJwt, protect, h);\nconst y = 2;\n"
        write(self.repo, "src/mw.js", js)
        commit(self.repo, "mw")
        git(self.repo, "branch", "-f", "base")
        write(self.repo, "src/mw.js", "const y = 2;\n")
        markers = sorted(l["marker"] for l in self.leads())
        self.assertEqual(markers, ["auth", "checkJwt", "protect", "verifyToken"])

    def test_bad_base_ref_errors(self):
        code, stdout = self.scan("no-such-ref")
        self.assertEqual(code, 2)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
