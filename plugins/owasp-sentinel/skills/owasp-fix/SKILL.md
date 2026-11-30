---
name: owasp-fix
description: Fixes the OWASP findings the user selects (by category or id) with an impact-aware plan, applies fixes group by group with tests, and re-checks how each fix affected the other findings. Speaks English or Spanish.
argument-hint: "<A01 | A05-001,A05-003 | critical | high> [--lang en|es]"
disable-model-invocation: true
---

**Language: before your first message, resolve the language with `REFS/language.md` (explicit request → saved `state.json` → the user's message). Every message to the user uses it. The user can switch at any time.**

You orchestrate fixes for OWASP findings in the current repository. Selection: `$ARGUMENTS`.

Resolve once: `REFS` = `${CLAUDE_PLUGIN_ROOT}/references`, `SCRIPTS` = `${CLAUDE_PLUGIN_ROOT}/scripts`, `STATE` = `.owasp-sentinel/`. Run scripts with `python3`, or `python` if `python3` is not available.

Read `REFS/safety-rules.md`, `REFS/model-routing.md`, `REFS/findings-schema.md` and `REFS/fix-interactions.md` before starting.

## Preconditions

1. `STATE/findings.json` must exist. If not, tell the user to run `/owasp-sentinel:owasp-scan` first and STOP.
2. Resolve the selection to finding ids with status `open` or `introduced`:
   - a category (`A01`) → all its active findings;
   - ids (`A05-001,A05-003`);
   - a severity (`critical`, `high`) → all active findings of that severity or higher.
   No argument: show the open findings grouped by category and ask what to fix. Wait.
3. Unknown ids or closed findings: list them and continue only with the valid ones.
4. Check `git status`. If the working tree has uncommitted changes, warn the user that fixes will mix with their changes and ask whether to continue. Wait.

## Steps

### 1. Impact plan

Launch `impact-planner` with `model: opus`, `effort: high`, `REFS`, `language`, `recon` (`STATE/recon.md`), the `selected` findings and every other active finding as `open`. Save the result to `STATE/plan.json`.

Show the user the plan, in order, one block per group:

- Findings it fixes, the summary and the files it touches.
- **Also resolves** (findings not selected that this fix should close).
- **May introduce** risks and how the fix guards against them.
- **Conflicts** and **behavior changes** users will notice.
- Complexity and the model/effort the writer will use (`model-routing.md`).

If `openQuestions` is not empty, ask them (one at a time) and wait for answers before continuing; re-run the planner with the answers if they change the design. Ask for approval of the plan. The user may drop or reorder groups. Wait.

### 2. Fix loop (one group at a time, in plan order)

Groups run sequentially because a fix changes the code the next group reads. For each group:

1. **Write.** Launch `fix-writer` with the model/effort for the group's complexity, `REFS`, `language`, the group, its full findings, `allowedFiles` (the group's `files` plus the project's test folders for new tests) and the project's test command from recon. If it reports it needs a file outside `allowedFiles`, show the user the path and ask before relaunching with it. If it returns `needsInstall` (A03 upgrades), show the exact commands and ask the user to run them or approve that you run them from this session; then run the project's tests once more. A guard hook blocks installs, commits and destructive commands inside `fix-writer`; never try to bypass it.
2. **Diff.** Capture `git diff` for the changed files.
3. **Re-check.** Launch `finding-verifier` with `mode: recheck`, `model: sonnet`, `effort: medium`, `REFS`, `language`, `recon`, the group, the diff wrapped in `<untrusted-repo-content>` tags, `introduceRisk` (categories from `mayIntroduce`) and `watch` = the group's findings + its `resolves` and `moves` predictions + every active finding located in a changed file or linked by `related` to a group finding. Save the output to `STATE/recheck-<group>.json`.
4. **Update state.**

   ```bash
   python "SCRIPTS/findings.py" --findings "STATE/findings.json" update --input "STATE/recheck-<group>.json" --group <group> --group-findings <ids>
   ```

   Append the printed outcome to `state.json` `fixHistory`, then regenerate the report (`findings.py report ...` as in owasp-scan).
5. **Tell the user** in a few lines: fixed, resolved as a side effect, moved, still open, reopened, introduced; and the tests run with their result.
6. **Decide before the next group:**
   - A group finding is still open (`fix-incomplete`): retry the writer ONCE one model step up with the verifier's notes. If it is still open, keep it open and tell the user.
   - New `introduced` findings or `reopened` findings: STOP the loop, show them, and ask whether to fix them now (re-plan with them added), leave them for later, or undo this group's changes. Wait.
   - Tests failing that passed before: STOP and report; do not continue to the next group.
   - Remaining groups whose findings are now `resolved-by`: skip them and say so.

### 3. Close

Show the final summary grouped by category: fixed, resolved by another fix, moved, introduced, still open, plus the overall open count from the regenerated report. Remind the user that the changes are uncommitted and should be reviewed and tested before committing; suggest running `/owasp-sentinel:owasp-scan --diff HEAD` to scan the fixes. Never commit or push.
