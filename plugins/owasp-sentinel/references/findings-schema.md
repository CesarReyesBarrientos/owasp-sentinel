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

`categories.<id>.status`: `pending` | `scanned` | `failed` | `not-applicable` | `skipped`. `revision` is written by `findings.py stamp`; `coverage` is the scanner's own statement of what it reviewed and what it could not. Both appear in the report's "Scope and coverage" section.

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

## Scanner output (`raw/<category>.json`)

Same finding shape without `status`, `history` and with a provisional id `<category>-Pnnn`. Only the orchestrator assigns final ids (`findings.py merge`), after every verifier batch returned, so parallel batches never collide.
