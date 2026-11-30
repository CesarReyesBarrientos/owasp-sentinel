# Evaluations

Unit tests prove the scripts work. They cannot tell whether the agents actually **find vulnerabilities**. These evaluations can: they run a real scan on a deliberately vulnerable app and score the result against a known answer key.

> The fixtures are intentionally insecure. Never install their dependencies, run them or deploy them. They are not part of the distributed plugin: only `plugins/owasp-sentinel/` is installed.

## Fixture: `vuln-shop`

A small Express shop with **29 planted vulnerabilities** covering all ten OWASP Top 10:2025 categories, plus **8 optional** ones (real but minor issues that only add credit when found). It authenticates with a `SameSite=None` session cookie, so cross-site issues such as the credentialed CORS policy, the preview XSS and CSRF are genuinely exploitable. It also has **7 decoys**: safe code that looks vulnerable, such as a parameterized query, MD5 used for an ETag, a fake password inside a test, and `execFile` with constant arguments.

`expected.json` lists every item with its file, line range, category, accepted alternative categories, and an anchor snippet. One item is marked `"latent": true`: weak code that is present but not exploitable today (`jsonwebtoken` 8.5.1, of which only `sign` and `decode` are used), which the scan should report as a low-severity latent finding. `tests/test_eval_score.py` checks that every anchor still sits inside its range and that a finding on any line of a range scores as that item, so the key cannot drift silently when the fixture is edited. When two items share lines they have different categories, and the scorer picks the one whose category matches. The source files contain no comments that hint at the answers.

## Run an evaluation

1. Copy the fixture, without its answer key, into a new git repo outside this repository:

   ```bash
   python evals/prepare.py --fixture vuln-shop --dest ../vuln-shop-eval
   ```

   The destination must be new or empty. The script commits the files with a fixed identity and hooks disabled (Windows and POSIX), then prints the next steps.

2. Open Claude Code in that folder, install the plugin and run a full scan without prompts:

   ```text
   /plugin marketplace add CesarReyesBarrientos/owasp-sentinel
   /plugin install owasp-sentinel@owasp-sentinel
   /owasp-sentinel:owasp-scan --yes
   ```

3. Score it with the exact command `prepare.py` printed (it uses absolute paths):

   ```bash
   python evals/score.py --expected evals/fixtures/vuln-shop/expected.json \
     --findings <dest>/.owasp-sentinel/findings.json --json <dest>/score.json
   ```

## Reading the score

| Metric | Meaning |
| --- | --- |
| Recall | Required planted vulnerabilities found. A finding counts when it lands in the right file within ±3 lines of the range. |
| Category accuracy | Share of matched findings filed under the expected category or an accepted alternative. |
| Decoy hits | Findings on safe look-alike code: confirmed false positives. |
| Unexpected | Findings that match nothing. Review them: they are noise or a real issue missing from the key (then add it to `expected.json`). |
| Duplicates | Several findings for the same planted item. |
| Latent | Latent items (`"latent": true`) whose matching finding was also reported with `latent: true`, out of all latent items. |
| Downgraded to latent | Findings marked `latent: true` on an item that is exploitable. Informational: it changes neither recall nor the exit code. |

Use thresholds to gate changes to agent prompts, routing or verification:

```bash
python evals/score.py --expected ... --findings ... --min-recall 0.8 --max-decoy-hits 1
```

The exit code is 1 when a threshold fails. LLM runs vary, so compare a few runs before and after a change rather than a single one, and record the model/effort table that `state.json` keeps for each run.

## Adding a fixture

Create `evals/fixtures/<name>/` with the app and an `expected.json` in the same shape. Keep every anchor unique within its range, add decoys for the patterns scanners tend to over-report, and avoid comments that reveal the answers. Then extend `tests/test_eval_score.py` to check the new key.
