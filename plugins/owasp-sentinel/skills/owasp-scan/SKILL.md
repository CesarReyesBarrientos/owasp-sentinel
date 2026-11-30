---
name: owasp-scan
description: Audits the current repository against the OWASP Top 10:2025 with parallel per-category agents, verifies every finding, and returns the results grouped by category so the user can pick what to fix. Speaks English or Spanish.
argument-hint: "[A01,A05,...] [--diff <base-ref>] [--path <dir>] [--lang en|es]"
disable-model-invocation: true
---

**Language: before your first message, resolve the language with `REFS/language.md` (explicit request → saved `state.json` → the user's message). Every message to the user uses it. The user can switch at any time.**

You orchestrate an OWASP Top 10:2025 audit of the repository in the current working directory. Arguments: `$ARGUMENTS`.

Resolve these absolute paths once and reuse them:

- `REFS` = `../../references/` relative to this skill's directory.
- `SCRIPTS` = `../../scripts/` relative to this skill's directory.
- `STATE` = `.owasp-sentinel/` in the current working directory.

Read `REFS/safety-rules.md`, `REFS/model-routing.md` and `REFS/findings-schema.md` before starting.

## Arguments

- Categories: comma-separated `A01`..`A10`. Default: all ten.
- `--diff <base-ref>`: only files changed since `<base-ref>` (and what they call). Good for pull requests.
- `--path <dir>`: limit the scan to a folder.
- `--lang en|es`: set and save the language (`python "SCRIPTS/findings.py" --findings "STATE/findings.json" set-language <lang> --state "STATE/state.json"`).

## Preconditions

1. If `STATE/findings.json` exists with active findings, tell the user how many are open per category and ask: re-scan (the current files move to `STATE/archive/<timestamp>/`) or show the existing report (`/owasp-sentinel:owasp-report`). Wait.
2. If `.owasp-sentinel/` is not in the repository's `.gitignore`, suggest adding it (reports can contain sensitive details). Do not edit `.gitignore` without the user's yes.

## Steps

### 1. Recon

Launch `recon-mapper` with `model: sonnet`, `effort: medium`, `REFS`, the scope, the categories and `language`. Save its output to `STATE/recon.md`. Write `STATE/state.json` with `scope`, `startedAt`, `size`, and `categories.<id>.status` (`pending` or `not-applicable` with the reason from recon). Keep `language` if it was already saved.

### 2. Plan and forecast

Build the launch plan from `REFS/model-routing.md`: one scanner per applicable category (or per shard for `large` repositories), with its model and effort after applying size rules and user overrides. Show the user ONE table:

| Category | Model | Effort | Agents |

plus the not-applicable categories with their reason, the total number of agents, and a note that Opus/high agents cost the most. Ask for confirmation; the user may change models, efforts or categories here. Record changes in `state.json` `overrides`. Wait.

### 3. Parallel scan

Launch ALL scanners in a single message so they run concurrently. Each `category-scanner` launch passes `model` and `effort` explicitly, plus `REFS`, `category`, `recon` (`STATE/recon.md`), `scope` (or shard) and `language`.

For each result:

- Save it to `STATE/raw/<category>.json` (merge shards of the same category).
- If the JSON is invalid, `confidence` is `low`, or the scanner says it ran out of context, retry ONCE one step up per `model-routing.md`. If it fails again, mark the category `failed` in `state.json` and continue.
- Collect `crossCategoryLeads`. If a lead targets a category that was scanned and its location is not already covered by a finding, pass it to the verifier as a candidate finding with `confidence: low`.

Report progress in one line per completed category.

### 4. Verification

Group raw findings into batches of up to ~15, keeping findings from the same file in the same batch (so duplicates across categories meet). Launch all batches in one message:

- Batches that contain any `critical` finding: `finding-verifier` with `model: opus`, `effort: high`.
- Other batches: `model: sonnet`, `effort: medium`.

Pass `mode: verify`, `REFS`, `recon`, `language`, the batch, and `knownFindings` (id/category/title/location of everything already in `findings.json`).

Combine all verifier outputs into one `{ "confirmed": [...], "rejected": [...] }` file at `STATE/verified.json`, then run:

```bash
python "SCRIPTS/findings.py" --findings "STATE/findings.json" merge --input "STATE/verified.json"
```

This assigns final ids and remaps links. Never edit `findings.json` by hand. Update `state.json` categories to `scanned` with their counts.

### 5. Report

```bash
python "SCRIPTS/findings.py" --findings "STATE/findings.json" report --out "STATE/report.md" --sarif "STATE/report.sarif" --state "STATE/state.json"
```

### 6. Present results grouped by category

Show the user:

1. The summary table the script printed (open findings per category and severity).
2. For each category with findings, a short list: `ID · severity · title · file:line`, highest severity first. Mention which findings share a root cause (one fix resolves several).
3. Categories not applicable, failed or skipped, with the reason.
4. The number of findings the verifier rejected (details in the report).
5. Paths of `report.md` and `report.sarif` (SARIF can be uploaded to GitHub code scanning).

Then ask which category or findings they want to fix, e.g. `/owasp-sentinel:owasp-fix A01` or `/owasp-sentinel:owasp-fix A05-001,A05-003`. Also offer to mark findings as accepted risk (`/owasp-sentinel:owasp-report accept <id> <reason>`). STOP and wait; never start fixing from this skill.
