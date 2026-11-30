# Findings schema

All state lives in `.owasp-sentinel/` at the root of the audited repository:

| File | Written by | Content |
| --- | --- | --- |
| `state.json` | orchestrator | Scan metadata, category status, overrides, fix history. |
| `recon.md` | orchestrator (from `recon-mapper`) | Stack, entry points, trust boundaries, applicability per category. |
| `raw/<category>.json` | orchestrator (from each scanner) | Unverified findings of one category. |
| `votes/<batch>-<lens>.json` | orchestrator (from each `finding-verifier` vote) | One lens's votes for one batch. |
| `verified.json` | `findings.py tally` | Findings that won 2 of 3 lensed votes, and the rejected ones. |
| `findings.json` | orchestrator | Verified findings; the single source of truth. |
| `raw/secrets.json` | `scripts/secret_scan.py` | Masked secret findings (provisional ids `A04-Snnn`) and the `tool` that produced them; voted like scanner output. |
| `removed-controls.json` | `scripts/removed_controls.py` | Diff scopes only: leads for security controls the change removed (not findings). |
| `plan.json` | orchestrator (from `impact-planner`) | Current fix plan and progress per group. |
| `fixbench.json` | `scripts/fixbench.py` | Fix session: worktree path, base commit, checkpoints per group, closed flag. |
| `worktrees/<session>/` | `scripts/fixbench.py` | Detached git worktree where `fix-writer` edits code. |
| `patches/<group>.patch`, `patches/all.patch` | `scripts/fixbench.py` | Per-group and cumulative patches the user applies, keeps or discards. |
| `review-<group>.json`, `recheck-<group>.json` | orchestrator | `patch-reviewer` verdicts and `finding-verifier` rechecks; `findings.py update` runs only after the patch is applied. |
| `report.md` / `report.sarif` | `scripts/findings.py report` | Human report grouped by category / SARIF 2.1.0 for code-scanning tools. |
| `memory.json` | `scripts/memory.py record`, `facts --set` | Scan memory: file hashes, reusable verification decisions and recon facts. Never archived on re-scan. |
| `scan-plan.json` | `scripts/memory.py plan --out` | Whether this scan is incremental, why, the changed/added/deleted files, and `hashes` (the file-hash snapshot read by `filter`, `carry` and `record`). |
| `needed.json` / `reused.json` | `scripts/memory.py filter` | Raw findings that still need a vote (same shape as raw) / `{confirmed, rejected}`, always empty: memory reuses no decision in changed files and never drops a re-reported finding. |
| `facts.json` | orchestrator (from recon) | Security facts saved with `memory.py facts --set` and optionally mirrored to Engram. |
| `archive/<timestamp>/` | orchestrator | Previous scan's files; its `findings.json` is the `--previous` input of `memory.py carry`. |

Subagents return text/JSON to the orchestrator; only the orchestrator writes these files. `findings.json` is changed ONLY through `scripts/findings.py` (`merge`, `update`, `accept`), never edited by hand, so ids, links and history stay consistent.

## `state.json`

```json
{
  "language": "es",
  "revision": { "commit": "4d818e0...", "branch": "main", "dirty": false, "trackedStateFiles": [], "scope": "full", "pluginVersion": "0.2.0", "at": "2026-11-30T10:00:00Z" },
  "startedAt": "2026-11-30T10:00:00Z",
  "size": "medium",
  "categories": {
    "A01": { "status": "scanned", "model": "opus", "effort": "high", "findings": 4, "coverage": "All 42 routes reviewed; websocket handlers not reviewed." },
    "A03": { "status": "failed", "reason": "Scanner returned invalid JSON twice." },
    "A07": { "status": "not-applicable", "reason": "No authentication in this library." }
  },
  "overrides": { "A05": { "model": "opus", "effort": "high" } },
  "fixHistory": [ { "group": "G1", "at": "...", "findings": ["A01-001"], "outcome": { "fixed": ["A01-001"] } } ]
}
```

`categories.<id>.status`: `pending` | `scanned` | `failed` | `not-applicable` | `skipped` | `reused` (incremental scan with no relevant change in this category; its previous results were kept). `revision` is written by `findings.py stamp`; `coverage` is the scanner's own statement of what it reviewed and what it could not. Both appear in the report's "Scope and coverage" section.

## Verification votes

Each `finding-verifier` vote: `{ "id", "lens": "reachability|defenses|impact", "verdict": "confirmed|latent|false_positive", "evidence": "path:line ...", "severity"?, "reason", "duplicateOf"?, "related"? }`.

- `confirmed`: present, ships, reachable and the attacker gains something.
- `latent`: present in shipped code, but reachability or gain is not proven today (e.g. a vulnerable dependency never imported, a weak token stored but never consumed).
- `false_positive`: nothing weak is present in shipped code.

`findings.py tally` rules:

- A `confirmed` or `latent` vote needs a `path:line` in `evidence`; without it the vote counts as `false_positive`.
- Kept as exploitable when 2 lenses vote `confirmed`.
- Otherwise kept as latent when `confirmed` + `latent` votes reach 2: `severity` is forced to `low`, `confidence` to `medium`, and the finding gets `latent: true`.
- Otherwise rejected when 2 lenses vote `false_positive`.
- A split with fewer than 3 votes asks for the missing lens (`needsVote`); `verified.json` is written only when every finding is decided.
- Exploitable findings: severity = median of the confirming votes, never higher than the scanner's severity; any non-`confirmed` vote lowers `high` confidence to `medium`.
- Two supporting (`confirmed` or `latent`) votes with the same `duplicateOf` reject the finding as a duplicate; their `related` links are kept.
- Kept findings carry `verification: { "confirmed": 2, "latent": 1, "votes": 3, "lenses": [...] }`.

## `findings.json`

```json
{
  "schemaVersion": 1,
  "owaspEdition": "2025",
  "generatedAt": "2026-11-30T10:00:00Z",
  "findings": [
    {
      "id": "A05-001",
      "category": "A05",
      "title": "SQL built by string concatenation in order search",
      "severity": "high",
      "confidence": "high",
      "cwe": ["CWE-89"],
      "location": { "file": "src/orders/repository.js", "line": 42, "symbol": "searchOrders" },
      "evidence": "Short code excerpt or description of the vulnerable path (no secrets).",
      "exploit": "How an attacker reaches and abuses it, step by step.",
      "fix": "Concrete remediation for this codebase, naming the helper/API to use.",
      "rootCause": "raw-sql-in-repositories",
      "related": [
        { "id": "A05-002", "relation": "same-root-cause" }
      ],
      "status": "open",
      "history": []
    }
  ],
  "rejected": [
    { "id": "A05-P003", "reason": "Query uses bound parameters via knex where().", "at": "2026-11-30T10:05:00Z" }
  ]
}
```

### Field rules

- `id`: `<category>-<3-digit sequence>`; never reused, even after a finding is fixed.
- `category`: `A01`..`A10`.
- `severity`: `critical` | `high` | `medium` | `low`.
  - `critical`: remotely exploitable without authentication, or leads to full data/system compromise.
  - `high`: exploitable by an authenticated user or with a realistic precondition; serious impact.
  - `medium`: needs unusual conditions, or limited impact.
  - `low`: hardening / defense in depth.
- `confidence`: `high` | `medium` | `low` (after verification).
- `latent`: optional boolean, set by `tally`. `true` means present in shipped code but not exploitable today; always `low` severity, fix as hardening. The report shows it as "low (latent)" and SARIF as level `note`, `security-severity` `2.0`, tag `latent`.
- `rootCause`: short kebab-case key shared by findings that one fix would resolve together. Optional.
- `related[].relation`:
  - `same-root-cause`: one fix resolves both.
  - `same-location`: they touch the same function/block; fixes must be applied together or in order.
  - `fix-may-affect`: fixing one may resolve, move or worsen the other (see `fix-interactions.md`).
  - `duplicate-of`: the verifier merged this finding into another one.
- `status`:
  - `open`: confirmed, not fixed.
  - `fixed`: resolved by its own fix; re-check confirmed it.
  - `resolved-by`: resolved as a side effect of another fix (`history` names it).
  - `introduced`: new finding created by a fix; treated like `open`.
  - `accepted-risk`: the user decided not to fix it.
  - Findings the verifier refuted are not findings: they go to the top-level `rejected` list (shown with `--include-closed`).
- `history[]`: `{ "at": ISO date, "event": "fixed|resolved-by|moved|introduced|reopened|fix-incomplete|accepted-risk", "by": "<fix group id or user>", "note": "..." }`.
- Prose fields (`title`, `evidence`, `exploit`, `fix`, notes) are written in the language resolved by `language.md`; keys and enum values are always English.

## Scan memory (`memory.json`)

```json
{
  "schemaVersion": 1,
  "policyVersion": "1",
  "pluginVersion": "0.5.0",
  "revision": "4d818e0...",
  "categories": ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"],
  "fileHashes": { "src/orders/repository.js": "<sha256 of the file bytes>" },
  "decisions": [
    { "fingerprint": "<sha256>", "category": "A05", "file": "src/orders/repository.js", "location": { "file": "src/orders/repository.js", "line": 42 },
      "id": "A05-001", "verdict": "confirmed|latent|rejected", "reason": "only for rejected", "finding": { "...": "the kept finding, for confirmed/latent" }, "at": "..." }
  ],
  "facts": { "summary": "...", "items": [ { "fact": "...", "files": ["src/auth.js"], "fileHashes": { "src/auth.js": "<sha256>" } } ] },
  "incrementalScans": 2,
  "lastFullScanAt": "2026-11-30T10:00:00Z"
}
```

Memory only saves work: it never changes what a fresh full scan would conclude for the current code.

- `fileHashes` covers tracked and untracked-not-ignored files (`git ls-files -co --exclude-standard`), minus `.owasp-sentinelignore` globs, `.env*` files, symlinks and `.owasp-sentinel/`.
- A decision's `fingerprint` is the sha256 of the category, the repository-relative path and the lines `[line-3, line+3]` of the current file, each stripped (the whole file when `line` is null). Wording, title and indentation do not change it; lines inserted above do not change it; editing the code around the finding does. A file that is gone, outside the repository or too short gives no fingerprint and is never reused.
- `memory.py` validates every field's type on load. An unreadable or invalid file is treated as no memory: `plan` returns a full scan with reason `memory invalid: <what>`, never a crash. Empty `fileHashes` while the repository has files also forces a full scan.
- `plan` forces a full scan when there is no memory, with `--full`, or when `schemaVersion`, `policyVersion` (bumped whenever scanner, verifier or tally rules change) or the plugin's major.minor version differ, or when a requested category was not covered by the last scan. Safety net for cross-file effects: it also forces one after `MAX_INCREMENTAL_SCANS` (5) incremental scans in a row, or when `lastFullScanAt` is `MAX_DAYS_WITHOUT_FULL` (30) days old or missing.
- `filter` sends every raw finding in a changed or added file to the vote, and every other one too, except a finding in an unchanged file with a confirmed/latent decision for the same fingerprint AND category: that one is counted as `carried` and restored by `carry`. Rejected decisions never drop a re-reported finding. Links from needed findings to a carried one are remapped to its final id.
- `carry` copies, from the previous `findings.json`, every finding (any status, with id, history and accepted risk) whose file is unchanged, plus remembered rejections in unchanged files; it skips anything whose fingerprint was voted again this run (`--needed`), ids already in the new store, and files whose hash differs from the plan snapshot (listed in `changedDuringScan`). Run it before the merges so new ids never collide.
- `record` stores a decision for every open, introduced or accepted-risk finding (fixed ones are dropped: their resolution may depend on code elsewhere) and every rejected raw finding. Older decisions are kept only when their fingerprint still matches and their file (on a full scan: their category) was not rescanned this run. When two decisions hold the same final id, only the newest is kept. At most 5,000 decisions are kept (newest first). With `--plan`, it stores the plan's hash snapshot and updates `incrementalScans` (+1 on incremental scans, 0 and a new `lastFullScanAt` on full ones).
- Memory applies to full-repository scans only; `--diff` and `--path` scopes neither read nor write it.

## Scanner output (`raw/<category>.json`)

Same finding shape without `status`, `history` and with a provisional id `<category>-Pnnn`. Only the orchestrator assigns final ids (`findings.py merge`), after every verifier batch returned, so parallel batches never collide.
