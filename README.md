# owasp-sentinel

[Español](README.es.md)

A Claude Code plugin that audits your codebase against the **OWASP Top 10:2025**, using parallel agents that each specialize in one category. It verifies every finding, groups the results by category so you choose what to fix, and fixes them while tracking how each fix affects the other findings.

It talks to you in **English or Spanish** and you can switch at any time.

## Install

```text
/plugin marketplace add CesarReyesBarrientos/owasp-sentinel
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
  findings.py stamp ─► audited commit, branch, dirty tree
  removed_controls.py (--diff only) ─► controls the change removed
  recon-mapper (sonnet/medium) ─► recon.md
  secret_scan.py (gitleaks → trufflehog → builtin, masked) ─► raw/secrets.json
  category-scanner × N in parallel (model/effort per category) ─► raw/<cat>.json + coverage
  finding-verifier × 2 lenses per batch (+1 lens on split votes) ─► votes/
  findings.py tally (2 of 3) + merge ─► findings.json
  findings.py report ─► report.md + report.sarif, grouped by category

owasp-fix
  impact-planner (opus/high) ─► ordered fix groups + predicted side effects
  fixbench.py start ─► detached worktree (your working tree is untouched)
  for each group:
    fix-writer (model by complexity) ─► code + regression tests in the worktree
    fixbench.py checkpoint ─► patches/<group>.patch
    patch-reviewer ─► approve / object (one revision round, then revert)
    finding-verifier recheck ─► fixed / resolved-by / moved / introduced
  you choose: apply all patches / keep them / discard
  findings.py update ─► only after the patches are applied
```

### Cost-aware model routing

Each agent runs with the model and effort its task needs. The most capable model is not used for everything. For example, Opus with high effort handles access control and insecure design, which need reasoning about intent across files. Haiku reads manifests and audit-tool output for supply chain. Sonnet covers the pattern-heavy categories. The full table and the escalation rules are in [`model-routing.md`](plugins/owasp-sentinel/references/model-routing.md). Before scanning you see the plan and can change it.

### Verification by vote

A finding is kept only if two independent verifiers confirm it, each attacking it from a different angle: **reachability** (can attacker input get there?), **defenses** (is there a control that stops it?) and **impact** (what does the attacker gain?). Every confirmation must cite a `file:line`, and the default vote is "false positive". The third lens runs only when the first two disagree. The vote is counted by a script, not by a model. Severity can only go down from what the scanner reported, and a split vote lowers high confidence to medium. Weak code that ships but is not exploitable today (for example a vulnerable dependency that is never imported) is not discarded: verifiers vote it **latent**, and it is kept as low severity, marked "latent", to fix as hardening.

### Coverage you can trust

The report opens with a "Scope and coverage" section. It shows the audited commit and branch, warns if uncommitted changes were included, and lists each category with its status, the model and effort used, and what the scanner says it could not review. You can see what was checked and what was not.

### Secrets and removed controls

Before any model runs, `secret_scan.py` looks for hardcoded secrets with gitleaks or trufflehog when they are installed, or with built-in patterns otherwise. Values are always masked. It also reports `.env` files tracked by git without reading their contents. These findings go through the same vote as the rest. With `--diff`, `removed_controls.py` lists security controls the change deleted (auth middleware, CSRF, rate limits, signature checks, validation) that do not reappear in the same file, and every scanner checks those first. Installing [gitleaks](https://github.com/gitleaks/gitleaks) is recommended.

### Patches, not edits

Fixes are written in a separate git worktree, never in your working tree. Each fix group becomes a patch. An independent, read-only `patch-reviewer` checks that the patch is targeted, opens no new attack path, changes behavior only as declared and has tests. A patch that fails review twice is reverted and left for your decision. At the end you choose to apply all patches, keep them in `.owasp-sentinel/patches/`, or discard them. Findings are marked fixed only after the patches are applied.

### Fixes that affect other findings

Fixes are not independent. One ownership middleware can close a dozen IDOR findings. A new error handler can leak stack traces. New audit logs can end up writing tokens. The planner groups findings by shared root cause and location, orders the groups (dependencies → authentication → authorization → the rest), and predicts which findings each fix resolves, moves or might introduce. After each group, a re-check reads the code again and updates only what it actually observes. If a fix introduces or reopens a finding, the loop stops and asks you what to do. Details: [`fix-interactions.md`](plugins/owasp-sentinel/references/fix-interactions.md).

### State

Everything is stored in `.owasp-sentinel/` inside the audited repository. That folder ignores itself: the plugin creates `.owasp-sentinel/.gitignore` containing `*`, so audit reports, which can contain sensitive details, are never committed or pushed by accident. Your project's own `.gitignore` is not modified. If audit files were committed before, the scan warns you and suggests `git rm -r --cached .owasp-sentinel`. `findings.json` is changed only through `scripts/findings.py`, which assigns ids, keeps links symmetric and records history.

## Safety

- Static analysis only: it never sends requests to running systems or executes exploits.
- Scanners, verifiers, planner and patch reviewer are read-only. Only `fix-writer` edits code, only in an isolated worktree, and only after you approve the plan. Your working tree changes only when you approve applying the patches.
- A `PreToolUse` hook enforces this. Scanners can only run allowlisted read-only commands. `fix-writer` cannot commit, push, switch branches, install packages or run `rm -rf`. Your own commands in the main session are never affected. The hook is best-effort and blocks anything it cannot parse.
- Repository content is treated as data, never as instructions.
- Secrets are reported masked. `.env*` files are not opened unless you allow it.
- It never commits, pushes or changes CI settings.

This plugin helps find and fix issues. It does not replace a professional security assessment or penetration test.

## Related projects

- [OWASP Secure Agent Playbook](https://owasp.org/secure-agent-playbook/): official OWASP skills for secure code review (Top 10, ASVS, API Top 10).
- [Claude Security](https://code.claude.com/docs/en/claude-security): Anthropic's multi-agent vulnerability scan with CWE classification and SARIF export.
- [owasp-security-audit](https://claudemarketplaces.com/plugins/ssiertsema-claude-code-plugins/owasp-security-audit): community multi-agent OWASP audit with technical and stakeholder reports.

owasp-sentinel focuses on three things: cost-aware routing per category, results grouped so you can choose what to fix, and fixes that account for their effect on other findings.

## Evaluations

`evals/` holds a deliberately vulnerable app with an answer key and a scorer that measures recall, false positives on decoys and category accuracy of a real scan. Use it before and after changing agent prompts or routing. See [evals/README.md](evals/README.md).

## Development

```bash
python -m unittest discover -s tests
```

The tests cover:

- the state script: vote counting, ids, links, re-check outcomes, revision stamp, coverage, reports in both languages, SARIF;
- the Bash guard: allowed and blocked commands per agent, and the hook process exit codes;
- the plugin structure: valid model and effort for every agent, read-only agents, a playbook for every category, skills that only reference files that exist.

## License

MIT. See [LICENSE](LICENSE).
