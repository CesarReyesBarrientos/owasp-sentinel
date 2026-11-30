---
name: owasp-scan
description: Audits the current repository against the OWASP Top 10:2025 with parallel per-category agents, verifies every finding, and returns the results grouped by category so the user can pick what to fix. Speaks English or Spanish.
argument-hint: "[A01,A05,...] [--diff <base-ref>] [--path <dir>] [--full] [--forget] [--yes] [--lang en|es]"
disable-model-invocation: true
---

**Language: before your first message, resolve the language with `REFS/language.md` (explicit request → saved `state.json` → the user's message). Every message to the user uses it. The user can switch at any time.**

You orchestrate an OWASP Top 10:2025 audit of the repository in the current working directory. Arguments: `$ARGUMENTS`.

Resolve these absolute paths once and reuse them:

- `REFS` = `${CLAUDE_PLUGIN_ROOT}/references`
- `SCRIPTS` = `${CLAUDE_PLUGIN_ROOT}/scripts`
- `STATE` = `.owasp-sentinel/` in the current working directory.

Run scripts with `python3`, or `python` if `python3` is not available.

Read `REFS/safety-rules.md`, `REFS/model-routing.md` and `REFS/findings-schema.md` before starting.

## Arguments

- Categories: comma-separated `A01`..`A10`. Default: all ten.
- `--diff <base-ref>`: only files changed since `<base-ref>` (and what they call). Good for pull requests.
- `--path <dir>`: limit the scan to a folder.
- `--yes`: non-interactive run (evaluations, CI). Skip every confirmation: archive existing results automatically, launch the plan from `model-routing.md` without waiting, and end after step 6 without asking what to fix. Safety rules and the guard hook still apply.
- `--full`: ignore scan memory and rescan every file (memory is still updated at the end).
- `--forget`: delete scan memory (`STATE/memory.json`), then run a full scan.
- `--lang en|es`: set and save the language (`python "SCRIPTS/findings.py" --findings "STATE/findings.json" set-language <lang> --state "STATE/state.json"`).

## Preconditions

1. If `STATE/findings.json` exists with active findings, tell the user how many are open per category and ask: re-scan (the current files move to `STATE/archive/<timestamp>/`) or show the existing report (`/owasp-sentinel:owasp-report`). Wait. When archiving, move every audit file EXCEPT `memory.json`, `.gitignore`, `archive/` and `worktrees/`: scan memory must stay in place. Remember the archived `findings.json` path as `PREVIOUS` (also when it had no active findings).
2. Audit files must never reach the repository. Every `findings.py` command creates `STATE/.gitignore` containing `*`, so git ignores the whole folder without touching the project's own `.gitignore`. Run the `stamp` step (step 1) BEFORE you write any file into `STATE` yourself (recon, raw, votes, plan). Never write audit output outside `STATE`.

## Steps

### 0. Scan memory (full-repository scopes only)

Scan memory (`STATE/memory.json`, written by `SCRIPTS/memory.py`) lets a re-scan reuse what did not change: same results, far fewer tokens. It is keyed by file content hashes and by a fingerprint of the code around each finding, never by commit or by model wording. Skip this whole step, and every memory command below, for `--diff` and `--path` scopes: they keep the plain flow (tally on `STATE/raw/*.json`, merge `verified.json`).

If `--forget` was given, run `python "SCRIPTS/memory.py" forget --repo .` first. Then:

```bash
python "SCRIPTS/memory.py" plan --repo . --categories "<A01,...>" [--full] --out "STATE/scan-plan.json"
```

- `incremental: true`: tell the user in one line: "Incremental: N changed/added/deleted of M files; previous results reused for the rest (use --full to rescan everything)". `CHANGED` = `changed` + `added` + `deleted` (deleted files only drop their old findings).
- `incremental: false`: tell the user in one line that this is a full scan and why (`reason`: no memory, `--full`, memory invalid, policy or plugin version changed, categories not covered, or the safety net: 5 incremental scans in a row or 30 days since the last full scan, because an edit in one file can fix or break code in another that only a full scan re-checks).
- The plan file also holds a hash snapshot of every file; `filter`, `carry` and `record` read it through `--plan` instead of hashing the repository again.
- Incremental with nothing changed: skip recon, secrets, scanners and voting. Run the `carry` and `record` commands of the **Merge** in step 4 (`carry` with no `--needed`/`--reused`, `record` with no `--raw`/`--verified`), set every requested category in `state.json` to `status: reused` with coverage "No relevant changes since `<previousRevision short>`; previous results reused.", generate the report (step 5) and say the audit was reused unchanged.

**Optional Engram facts.** Only if the `mem_search`/`mem_save` tools are available in this session (otherwise skip silently): call `mem_search` for topic `owasp-sentinel/<repo-name>/facts` (`<repo-name>` = the repository folder name). Also run `python "SCRIPTS/memory.py" facts --get --repo .` (local copy; it drops facts whose files changed and lists them as `stale`). Pass both to recon as `knownFacts`, facts to re-verify against the current code. Never store findings, evidence or secrets in Engram.

### 1. Recon

First record which revision is being audited (commit, branch, whether the working tree has uncommitted changes):

```bash
python "SCRIPTS/findings.py" stamp --state "STATE/state.json" --repo . --scope "<full | diff:<base> | path:<dir>>"
```

If the tree is dirty, tell the user in one line that uncommitted changes are included in the audit.

If `revision.trackedStateFiles` is not empty, audit files were committed earlier and are still tracked (the ignore rule does not apply to tracked files). Warn the user, list them, and suggest `git rm -r --cached .owasp-sentinel` plus a commit to stop tracking them. Do not run it yourself.

If the scope is `diff:<base>`, find security controls the change removed before launching recon (you run it, not a subagent):

```bash
python "SCRIPTS/removed_controls.py" scan --repo . --base "<base>" --out "STATE/removed-controls.json"
```

It lists removed lines that carried a control (auth guard, CSRF, rate limit, signature check, sanitizer, validator) whose identifier does not reappear in an added line of the same file. These are leads, not findings. If it exits with an error (unknown base ref), tell the user and stop.

Launch `recon-mapper` with `model: sonnet`, `effort: medium`, `REFS`, the scope, the categories, `language`, `knownFacts` (if any) and, for diff scopes, `removedControlLeads` (the content of `STATE/removed-controls.json`). For an incremental scan, launch it instead with `mode: update`, `model: sonnet`, `effort: low`, `previousRecon` (the archived `recon.md`), `changedFiles` (`CHANGED`) and `knownFacts`. Pass the globs of `.owasp-sentinelignore` (if the file exists) as `ignoredPaths`. Save its output to `STATE/recon.md`. Update `STATE/state.json` with `startedAt`, `size`, and `categories.<id>.status` (`pending` or `not-applicable` with the reason from recon). Keep `language` and `revision`.

### 1b. Secrets

Run the secret scanner yourself (not a subagent). It uses `gitleaks` if installed, else `trufflehog`, else a builtin regex fallback; it never reads `.env*` contents and masks every value:

```bash
python "SCRIPTS/secret_scan.py" scan --repo . --out "STATE/raw/secrets.json"
```

It prints `{tool, findings, envFilesTracked}`. Its findings are raw A04 findings (ids `A04-Snnn`) and go through the same verification vote as scanner findings in step 4. Record `secretsTool` in `state.json`. Never print secret values; the file only holds masked ones.

### 2. Plan and forecast

For an incremental scan, a category with no plausibly relevant file in `CHANGED` (e.g. A03 when no manifest, lockfile or CI file changed) may be skipped: mark it `status: reused` with coverage "No relevant changes since `<previousRevision short>`; previous results reused." and launch no scanner. Never skip a category that has a previous finding in a file in `CHANGED`.

Build the launch plan from `REFS/model-routing.md`: one scanner per applicable category (or per shard for `large` repositories), with its model and effort after applying size rules and user overrides. Show the user ONE table:

| Category | Model | Effort | Agents |

plus the not-applicable and reused categories with their reason, the total number of agents, a note that Opus/high agents cost the most, and which secrets tool ran with its finding count. If only the builtin fallback was available, say so and suggest installing `gitleaks` for better coverage. For diff scopes, also show the number of removed-control leads per category. Ask for confirmation; the user may change models, efforts or categories here. Record changes in `state.json` `overrides`. Wait.

### 3. Parallel scan

Launch ALL scanners in a single message so they run concurrently. Each `category-scanner` launch passes `model` and `effort` explicitly, plus `REFS`, `category`, `recon` (`STATE/recon.md`), `scope` (or shard), `language` and `ignoredPaths` (the `.owasp-sentinelignore` globs, if any). For an incremental scan pass `scope: incremental` with `changedFiles` (`CHANGED`) and the recon leads that touch them. For diff scopes, also pass `removedControlLeads`: the leads from `STATE/removed-controls.json` whose `likelyCategory` is that category, as priority leads. To the A04 scanner pass `secretsAlreadyScanned: true` so it does not re-report what is in `STATE/raw/secrets.json`.

For each result:

- Save it to `STATE/raw/<category>.json` (merge shards of the same category).
- Record in `state.json` `categories.<id>`: `status: scanned`, the `model` and `effort` actually used, and the scanner's `coverage` text (what it checked and what it could NOT review). Coverage is shown in the report; never drop it.
- If the JSON is invalid, `confidence` is `low`, or the scanner says it ran out of context, retry ONCE one step up per `model-routing.md`. If it fails again, mark the category `failed` with a `reason` in `state.json` and continue.
- Collect `crossCategoryLeads`. If a lead targets a category that was scanned and its location is not already covered by a finding, pass it to the verifier as a candidate finding with `confidence: low`.

Report progress in one line per completed category.

### 4. Verification (2 of 3 lensed votes)

A finding is kept only when two independent verifiers, each attacking it from a different lens, confirm it with a cited `file:line`. Weak code that ships but is not exploitable today gets `latent` votes and is kept as `low` severity with `latent: true`. The vote is counted by `findings.py tally`, never by you or by a model.

Raw findings are every `STATE/raw/*.json`, including `STATE/raw/secrets.json` from step 1b. For full-repository scopes, first let memory remove what it already decided:

```bash
python "SCRIPTS/memory.py" filter --repo . --raw STATE/raw/*.json --plan "STATE/scan-plan.json" --out-needed "STATE/needed.json" --out-reused "STATE/reused.json"
```

It prints `{needed, reusedConfirmed, reusedRejected, carried}`. Only the findings in `STATE/needed.json` are voted: use that file instead of `STATE/raw/*.json` for the batches and for every `tally --raw` below. Memory never changes what a full scan would conclude: every finding in a changed or added file is voted again, and so is every finding the scanners report in an unchanged file unless memory holds a confirmed or latent decision for the same code (those are `carried` and come back through `carry` with their previous id, status and history). A previous rejection never drops a finding the scanners reported again. `reused.json` stays empty; keep it in the commands below. A full plan sends everything to the vote. If `needed` is 0, skip both rounds and run `tally` once with no votes (it writes an empty `verified.json`). Tell the user in one line how many findings were reused and how many go to the vote.

Group them into batches of up to ~15, keeping findings from the same file in the same batch (so duplicates across categories meet). Model per batch: `opus`/`high` if the batch contains any `critical` finding, otherwise `sonnet`/`medium`.

**Round 1.** For every batch launch TWO `finding-verifier` agents, one with `lens: reachability` and one with `lens: defenses`. Launch all of them in one message. Pass `mode: verify`, `lens`, `REFS`, `recon`, `language`, the batch, and `knownFindings` (id/category/title/location of everything already in `findings.json`). Wrap any code excerpts you include in `<untrusted-repo-content>` tags. Save each output to `STATE/votes/<batch>-<lens>.json`. If an output is not valid JSON or misses findings of its batch, relaunch that same lens once.

**Count.**

```bash
python "SCRIPTS/findings.py" tally --raw STATE/raw/*.json --votes STATE/votes/*.json --out "STATE/verified.json"
```

**Round 2 (only for split votes).** If the result says `"complete": false`, launch `lens: impact` verifiers only for the findings listed in `needsVote` (grouped in batches the same way, all in one message), save them to `STATE/votes/<batch>-impact.json`, and run the same `tally` command again. After this round every finding is decided; if `needsVote` is still not empty (a verifier failed twice), mark those findings in `state.json` `unverified` and tell the user they were not reviewed.

**Merge.** For full-repository scopes, in this order (`carry` first, so new ids never collide with carried ones; skip `carry` when there is no `PREVIOUS`):

```bash
python "SCRIPTS/memory.py" carry --repo . --previous "<PREVIOUS>" --findings "STATE/findings.json" --plan "STATE/scan-plan.json" --needed "STATE/needed.json" --reused "STATE/reused.json"
python "SCRIPTS/findings.py" --findings "STATE/findings.json" merge --input "STATE/reused.json" --keep-status
python "SCRIPTS/findings.py" --findings "STATE/findings.json" merge --input "STATE/verified.json"
python "SCRIPTS/memory.py" record --repo . --findings "STATE/findings.json" --raw STATE/raw/*.json --verified "STATE/verified.json" "STATE/reused.json" --categories "<A01,...>" --plan "STATE/scan-plan.json"
```

`carry` copies previous findings (id, status, accepted risk, history) and rejections from unchanged files, except those voted again this run (`--needed`). It prints `changedDuringScan`: files edited after `plan` ran, whose previous results were not carried. If that list is not empty, warn the user in one line, name the files, and suggest re-running the scan. `record --plan` counts incremental scans for the safety net (a full scan resets the count) and stores the plan's hash snapshot, so a file edited during the scan is rescanned next time. `--keep-status` is only for `reused.json`, never for `verified.json`. For `--diff`/`--path` scopes run only the `verified.json` merge.

This assigns final ids and remaps links. Never edit `findings.json` by hand. Update `state.json` categories with their final counts.

**Facts.** If recon ran (full-repository scopes), write `STATE/facts.json` with recon's security facts: `{"summary": "<one paragraph: stack and auth mechanism>", "items": [{"fact": "...", "files": ["path"]}]}` covering the auth mechanism, where guards are applied, public routes by design, and accepted risks (finding id and title only). No evidence, code or secret values. Run `python "SCRIPTS/memory.py" facts --repo . --set "STATE/facts.json"`. If Engram is available, also `mem_save` the same summary and items with `topic_key: owasp-sentinel/<repo-name>/facts`; otherwise skip silently.

### 5. Report

```bash
python "SCRIPTS/findings.py" --findings "STATE/findings.json" report --out "STATE/report.md" --sarif "STATE/report.sarif" --state "STATE/state.json"
```

### 6. Present results grouped by category

Show the user:

1. The summary table the script printed (open findings per category and severity).
2. For each category with findings, a short list: `ID · severity · title · file:line`, highest severity first. Mention which findings share a root cause (one fix resolves several). After the exploitable ones, list the category's latent findings (`latent: true`) separately as hardening: `ID · low (latent) · title · file:line`, noting they are present in shipped code but not exploitable today.
3. Categories not applicable, failed, skipped or reused, with the reason, and the main coverage gaps the scanners reported (what was NOT reviewed).
4. The number of findings rejected by the vote (details in the report) and the audited revision (commit, and a warning if uncommitted changes were included).
5. Which secrets tool ran (`gitleaks`, `trufflehog` or the builtin fallback). For diff scopes, which removed-control leads became findings (by `file:line`) and how many were dismissed.
6. Paths of `report.md` and `report.sarif` (SARIF can be uploaded to GitHub code scanning).

Then ask which category or findings they want to fix, e.g. `/owasp-sentinel:owasp-fix A01` or `/owasp-sentinel:owasp-fix A05-001,A05-003`. Also offer to mark findings as accepted risk (`/owasp-sentinel:owasp-report accept <id> <reason>`). STOP and wait; never start fixing from this skill.
