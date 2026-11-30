# owasp-sentinel

[Español](README.es.md)

A Claude Code plugin that audits your codebase against the **OWASP Top 10:2025**, using parallel agents that each specialize in one category. It verifies every finding, groups the results by category so you choose what to fix, and fixes them while tracking how each fix affects the other findings.

It talks to you in **English or Spanish** and you can switch at any time.

## Install

```text
/plugin marketplace add CesarReyesB/owasp-sentinel
/plugin install owasp-sentinel@owasp-sentinel
```

Requires Python 3.9+ on `PATH` (standard library only).

## Commands

| Command | What it does |
| --- | --- |
| `/owasp-sentinel:owasp-scan [A01,A05] [--diff <ref>] [--path <dir>]` | Maps the repository, shows the cost plan (model and effort per agent), runs one scanner per category in parallel, verifies findings and shows them grouped by category. |
| `/owasp-sentinel:owasp-fix <A01 \| A05-001,A05-003 \| critical>` | Plans the fixes with their cross-finding impact, applies them group by group with regression tests, and re-checks what each fix resolved, moved or introduced. |
| `/owasp-sentinel:owasp-report [A01 \| all \| accept <id> <reason>]` | Shows the current findings, regenerates `report.md` and `report.sarif`, and records accepted risks. |
| `/owasp-sentinel:owasp-lang <en\|es>` | Sets the language for conversation and reports. |

## How it works

```text
owasp-scan
  recon-mapper (sonnet/medium) ─► recon.md
  category-scanner × N in parallel (model/effort per category) ─► raw/<cat>.json
  finding-verifier batches in parallel (tries to refute) ─► findings.json
  findings.py report ─► report.md + report.sarif, grouped by category

owasp-fix
  impact-planner (opus/high) ─► ordered fix groups + predicted side effects
  for each group:
    fix-writer (model by complexity) ─► code + regression tests
    finding-verifier recheck ─► fixed / resolved-by / moved / introduced
    findings.py update ─► state and report updated
```

### Cost-aware model routing

Each agent runs with the model and effort its task needs. The most capable model is not used for everything. For example, Opus with high effort handles access control and insecure design, which need reasoning about intent across files. Haiku reads manifests and audit-tool output for supply chain. Sonnet covers the pattern-heavy categories. The full table and the escalation rules are in [`model-routing.md`](plugins/owasp-sentinel/references/model-routing.md). Before scanning you see the plan and can change it.

### Fixes that affect other findings

Fixes are not independent. One ownership middleware can close a dozen IDOR findings. A new error handler can leak stack traces. New audit logs can end up writing tokens. The planner groups findings by shared root cause and location, orders the groups (dependencies → authentication → authorization → the rest), and predicts which findings each fix resolves, moves or might introduce. After each group, a re-check reads the code again and updates only what it actually observes. If a fix introduces or reopens a finding, the loop stops and asks you what to do. Details: [`fix-interactions.md`](plugins/owasp-sentinel/references/fix-interactions.md).

### State

Everything is stored in `.owasp-sentinel/` inside the audited repository. Add that folder to `.gitignore`, because reports can contain sensitive details. `findings.json` is changed only through `scripts/findings.py`, which assigns ids, keeps links symmetric and records history.

## Safety

- Static analysis only: it never sends requests to running systems or executes exploits.
- Scanners, verifier and planner are read-only. Only `fix-writer` edits code, and only after you approve the plan.
- Secrets are reported masked. `.env*` files are not opened unless you allow it.
- It never commits, pushes or changes CI settings.

This plugin helps find and fix issues. It does not replace a professional security assessment or penetration test.

## Related projects

- [OWASP Secure Agent Playbook](https://owasp.org/secure-agent-playbook/): official OWASP skills for secure code review (Top 10, ASVS, API Top 10).
- [Claude Security](https://code.claude.com/docs/en/claude-security): Anthropic's multi-agent vulnerability scan with CWE classification and SARIF export.
- [owasp-security-audit](https://claudemarketplaces.com/plugins/ssiertsema-claude-code-plugins/owasp-security-audit): community multi-agent OWASP audit with technical and stakeholder reports.

owasp-sentinel focuses on three things: cost-aware routing per category, results grouped so you can choose what to fix, and fixes that account for their effect on other findings.

## Development

```bash
python -m unittest discover -s tests
```

The tests cover the state script (ids, links, re-check outcomes, reports in both languages, SARIF) and the plugin structure (valid model and effort for every agent, read-only agents, a playbook for every category, skills referencing files that exist).

## License

MIT. See [LICENSE](LICENSE).
