---
name: owasp-fix
description: Fixes the OWASP findings the user selects (by category or id) with an impact-aware plan, writes fixes group by group with tests in an isolated worktree, has each patch independently reviewed, re-checks how each fix affected the other findings, and applies the patches only with the user's yes. Speaks English or Spanish.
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
4. Run `python "SCRIPTS/fixbench.py" status`. If a session is `active` from an earlier run, show its groups and patch paths and ask whether to apply it (`fixbench.py apply`), keep its patches only, or discard it; then run `fixbench.py discard`. Wait. A new session cannot start while one is active.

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

Fixes are never written to the user's working tree. They are written in a detached git worktree, snapshotted as one patch per group, reviewed by an independent `patch-reviewer`, and applied only at the end with the user's yes.

Start the workbench once, before the first group:

```bash
python "SCRIPTS/fixbench.py" start
```

It prints the worktree's absolute `path` (`WORKTREE` below) and `dirtyMainTree`. If `dirtyMainTree` is true, show its `warning`: patches are based on `HEAD`, the user's uncommitted changes are not included, and applying at the end may conflict with them. Ask whether to continue. Wait.

Groups run sequentially because a fix changes the code the next group reads; each group builds on the previous groups' checkpoints in `WORKTREE`. For each group:

1. **Write.** Launch `fix-writer` with the model/effort for the group's complexity, `REFS`, `language`, the group, its full findings, `worktree` = `WORKTREE`, `allowedFiles` (the group's `files` plus the project's test folders for new tests, relative to `WORKTREE`) and the project's test command from recon. If it reports it needs a file outside `allowedFiles`, show the user the path and ask before relaunching with it. If it returns `needsInstall` (A03 upgrades), show the exact commands and ask the user to approve that you run them from this session inside `WORKTREE` (so lockfile changes land in the patch); then run the project's tests there once more. If tests could not run because dependencies are missing in `WORKTREE` (ignored folders such as `node_modules` are not copied), ask the user whether to install them inside `WORKTREE` from this session or continue without running tests. A guard hook blocks installs, commits and destructive commands inside `fix-writer`; never try to bypass it.
2. **Checkpoint.**

   ```bash
   python "SCRIPTS/fixbench.py" checkpoint --group <group>
   ```

   It writes `STATE/patches/<group>.patch` (this group only) and refreshes `STATE/patches/all.patch` (all kept groups). If it reports no changes, the writer changed nothing: keep the group's findings open, tell the user, and go to the next group.
3. **Review the patch.** Launch `patch-reviewer` with the model/effort for the group's complexity (`low`/`medium` → `sonnet`/`medium`, `high` → `opus`/`high`), `REFS`, `language`, the group, its full findings, `patch` = `STATE/patches/<group>.patch` and `worktree` = `WORKTREE`. Save the output to `STATE/review-<group>.json`. On `approve`, go to step 5.
4. **One revision round** (verdict `object` or `unsure`):
   1. Relaunch `fix-writer` with the same model/effort and inputs plus `revision` = the reviewer's `objections`. `WORKTREE` still holds the first attempt, so the writer changes it in place.
   2. Run `fixbench.py checkpoint --group <group>` again. Checkpointing the last group again replaces its checkpoint: `<group>.patch` then holds the first attempt plus the revision, and `all.patch` is refreshed. If it prints `"withdrawn": true`, the revision undid the whole fix and the group was dropped exactly as by `revert`: treat it as reverted (step 4.4 without running `revert`).
   3. Launch `patch-reviewer` again with the same inputs and save it over `STATE/review-<group>.json`.
   4. If the revision checkpoint printed `"withdrawn": true`, the group is already reverted. Otherwise, if the verdict is still not `approve`, or the revision checkpoint reports no changes, undo the group:

      ```bash
      python "SCRIPTS/fixbench.py" revert --group <group>
      ```

      Keep its findings open, mark the group **needs your decision** with the reviewer's objections, skip steps 5–7 for it and continue with the next group.

   There is never a second revision round.
5. **Re-check.** Launch `finding-verifier` with `mode: recheck`, `model: sonnet`, `effort: medium`, `REFS`, `language`, `recon`, the group, `worktree` = `WORKTREE` (it reads the patched code there, never the user's working tree), the content of `STATE/patches/<group>.patch` wrapped in `<untrusted-repo-content>` tags as the diff, `introduceRisk` (categories from `mayIntroduce`) and `watch` = the group's findings + its `resolves` and `moves` predictions + every active finding located in a changed file or linked by `related` to a group finding. Save the output to `STATE/recheck-<group>.json`.
6. **Tell the user** in a few lines: the review verdict (approved, or approved after revision), and from the re-check: fixed, resolved as a side effect, moved, still open, reopened, introduced; and the tests run with their result. `findings.json` is not updated yet: the code lives only in the patch until the user applies it (Close).
7. **Decide before the next group:**
   - A group finding is still open (`fix-incomplete`): retry the writer ONCE one model step up with the verifier's notes, in `WORKTREE`; then `checkpoint --group <group>` again (it replaces the group's checkpoint), run `patch-reviewer` once (if it does not approve, `revert --group <group>` and mark the group **needs your decision**) and re-check. If the finding is still open, keep it open and tell the user.
   - New `introduced` findings or `reopened` findings: STOP the loop, show them, and ask whether to fix them now (re-plan with them added), leave them for later, or undo this group (`fixbench.py revert --group <group>`). Wait.
   - Tests failing that passed before: STOP and report; do not continue to the next group.
   - Remaining groups whose findings the re-checks marked `resolved-by`: skip them and say so.

### 3. Close

1. Show one line per group: `approved`, `approved after revision`, `reverted (needs your decision)` with the objections, or `skipped`; the patch path of each kept group; and `STATE/patches/all.patch` (all kept groups). Remind the user the patches were reviewed but not applied.
2. Ask the user to choose one, and wait. Never apply without an explicit yes.
   - **Apply now**: run `python "SCRIPTS/fixbench.py" apply`. On success, show the changed files. On conflict it changes nothing (working tree and index stay as they were) and exits 1: show the conflicting files and its `hint` (the user may resolve it by hand with `git apply --3way` on `all.patch`; never run it yourself), say the patches stay in `STATE/patches/`, and continue as **Keep patches only**.
   - **Keep patches only**: nothing is applied. The patches stay in `STATE/patches/`; `fixbench.py apply` still works later.
   - **Discard**: nothing is applied; after step 3, delete `STATE/patches/`.
3. In every case, run `python "SCRIPTS/fixbench.py" discard` to remove the worktree.
4. Only if the patch was applied, update the state for each kept group, in plan order:

   ```bash
   python "SCRIPTS/findings.py" --findings "STATE/findings.json" update --input "STATE/recheck-<group>.json" --group <group> --group-findings <ids>
   ```

   Append each printed outcome to `state.json` `fixHistory`, then regenerate the report (`findings.py report ...` as in owasp-scan). If nothing was applied, `findings.json` stays unchanged; say so.
5. Show the final summary grouped by category: fixed, resolved by another fix, moved, introduced, still open, needs your decision, plus the overall open count from the report. Remind the user that applied changes are uncommitted and should be reviewed and tested before committing; suggest running `/owasp-sentinel:owasp-scan --diff HEAD` to scan them. Never commit or push.
