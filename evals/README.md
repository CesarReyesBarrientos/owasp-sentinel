# Evaluations

Unit tests prove the scripts work. They cannot tell whether the agents actually **find vulnerabilities**. These evaluations can: they run a real scan on a deliberately vulnerable app and score the result against a known answer key.

> The fixtures are intentionally insecure. Never install their dependencies, run them or deploy them. They are not part of the distributed plugin: only `plugins/owasp-sentinel/` is installed.

## Fixture: `vuln-shop`

A small Express shop with **24 planted vulnerabilities** covering all ten OWASP Top 10:2025 categories, plus 2 optional ones. It also has **7 decoys**: safe code that looks vulnerable, such as a parameterized query, MD5 used for an ETag, a fake password inside a test, and `execFile` with constant arguments.

`expected.json` lists every item with its file, line range, category, accepted alternative categories, and an anchor snippet. `tests/test_eval_score.py` checks that every anchor still sits inside its range, so the key cannot drift silently when the fixture is edited. The source files contain no comments that hint at the answers.

## Run an evaluation

1. Copy the fixture to a scratch folder outside this repository and make it a git repo:

   ```bash
   cp -r evals/fixtures/vuln-shop /tmp/vuln-shop && cd /tmp/vuln-shop
   git init -q && git add -A && git -c user.name=eval -c user.email=eval@local commit -qm fixture
   ```

2. Open Claude Code there with the plugin installed, and run a full scan without prompts:

   ```text
   /owasp-sentinel:owasp-scan --yes
   ```

3. Score it:

   ```bash
   python evals/score.py --expected evals/fixtures/vuln-shop/expected.json \
     --findings /tmp/vuln-shop/.owasp-sentinel/findings.json --json /tmp/vuln-shop/score.json
   ```

## Reading the score

| Metric | Meaning |
| --- | --- |
| Recall | Required planted vulnerabilities found. A finding counts when it lands in the right file within ±3 lines of the range. |
| Category accuracy | Share of matched findings filed under the expected category or an accepted alternative. |
| Decoy hits | Findings on safe look-alike code: confirmed false positives. |
| Unexpected | Findings that match nothing. Review them: they are noise or a real issue missing from the key (then add it to `expected.json`). |
| Duplicates | Several findings for the same planted item. |

Use thresholds to gate changes to agent prompts, routing or verification:

```bash
python evals/score.py --expected ... --findings ... --min-recall 0.8 --max-decoy-hits 1
```

The exit code is 1 when a threshold fails. LLM runs vary, so compare a few runs before and after a change rather than a single one, and record the model/effort table that `state.json` keeps for each run.

## Adding a fixture

Create `evals/fixtures/<name>/` with the app and an `expected.json` in the same shape. Keep every anchor unique within its range, add decoys for the patterns scanners tend to over-report, and avoid comments that reveal the answers. Then extend `tests/test_eval_score.py` to check the new key.
