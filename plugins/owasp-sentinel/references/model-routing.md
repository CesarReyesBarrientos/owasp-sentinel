# Model and effort routing

Every subagent launch passes `model` AND `effort` explicitly. If omitted, a subagent inherits the caller's model, which makes cost unpredictable. Subagents appear namespaced in the Agent tool (e.g. `owasp-sentinel:category-scanner`); use the name exactly as the agent list shows it.

The principle: pay for reasoning only where the task needs it. Pattern matching and manifest reading are cheap; cross-file data flow and business-logic flaws are not.

## Scan phase

| Task | Agent | Model | Effort | Why |
| --- | --- | --- | --- | --- |
| Recon map | `recon-mapper` | sonnet | medium | Broad but shallow reading: stack, routes, auth, data access. |
| A01 Broken Access Control | `category-scanner` | opus | high | Needs to reason per route about who may do what, across files (IDOR, missing guards, SSRF). |
| A02 Security Misconfiguration | `category-scanner` | sonnet | medium | Config files, headers, CORS, debug flags: mostly local evidence. |
| A03 Software Supply Chain Failures | `category-scanner` | haiku | medium | Manifests, lockfiles, CI files and audit-tool output: mechanical. |
| A04 Cryptographic Failures | `category-scanner` | sonnet | medium | Recognizable APIs (hashes, ciphers, RNG, TLS, keys). |
| A05 Injection | `category-scanner` | sonnet | high | Source-to-sink tracing; high effort keeps the taint path honest. |
| A06 Insecure Design | `category-scanner` | opus | high | Business-logic and threat-model gaps; no pattern to grep for. |
| A07 Authentication Failures | `category-scanner` | sonnet | high | Session, password, token and MFA flows span several files. |
| A08 Software or Data Integrity Failures | `category-scanner` | sonnet | medium | Deserialization, unsigned artifacts, pipeline trust. |
| A09 Security Logging & Alerting Failures | `category-scanner` | sonnet | low | Presence/absence of logging on security events; low ambiguity. |
| A10 Mishandling of Exceptional Conditions | `category-scanner` | sonnet | medium | Fail-open paths, swallowed errors, leaked stack traces. |
| Verify vote, per lens (default) | `finding-verifier` | sonnet | medium | Two lenses (reachability, defenses) per batch; a third (impact) only for split votes. |
| Verify vote, batch with a `critical` | `finding-verifier` | opus | high | A wrong critical costs the most trust. |

Verification cost: 2 verifier runs per batch, plus 1 more only for the findings whose first two votes disagree. The 2-of-3 decision, the severity (it can only go down) and the confidence are computed by `findings.py tally`, not by a model.

## Fix phase

| Task | Agent | Model | Effort | Why |
| --- | --- | --- | --- | --- |
| Impact plan | `impact-planner` | opus | high | Must reason about how fixes interact across categories. |
| Fix a group, `low` complexity | `fix-writer` | sonnet | low | Local, mechanical change (parameterize a query, add a header). |
| Fix a group, `medium` complexity | `fix-writer` | sonnet | medium | Several files or a shared helper. |
| Fix a group, `high` complexity | `fix-writer` | opus | high | Central middleware, auth flow or data model change. |
| Review a patch, `low`/`medium` complexity | `patch-reviewer` | sonnet | medium | Independent check: targeted, no new attack path, behavior as declared, tests cover it. |
| Review a patch, `high` complexity | `patch-reviewer` | opus | high | Central auth/middleware changes are where a fix most often opens a new hole. |
| Revision round (one) | `fix-writer` | same as the group | same as the group | Addresses the reviewer's objections; a second objection reverts the group. |
| Re-check after a fix | `finding-verifier` (`mode: recheck`) | sonnet | medium | Confirms resolved, moved or newly introduced findings, reading the worktree. |

Deterministic steps cost no model calls: `scripts/secret_scan.py` (gitleaks/trufflehog/builtin), `scripts/memory.py` (incremental plan and reused decisions), `scripts/removed_controls.py` (diff scopes) and `scripts/fixbench.py` (worktree, patches, apply).

Fix complexity comes from the impact plan (`complexity` per group).

## Scaling rules

- **Incremental re-scans.** When `scripts/memory.py plan` says `incremental`, recon runs in `mode: update` with `sonnet`/`low` (it re-verifies only what touches changed files), scanners keep their model and effort but read only changed files (`scope: incremental`), categories with no relevant change are `reused` with no agent, and only findings memory has not decided (`needed.json`) are voted. The decision memory and `carry` are deterministic and cost no model calls.
- **Repository size.** Recon returns a `size` tier. For `large`, split a category scan into shards by module (one scanner per shard, same model/effort) instead of raising the model. At most 4 shards per category.
- **Small repositories.** For `small` (under ~50 source files), A02, A04, A08 and A10 drop one effort level (never below `low`). Model choice does not change.
- **Not applicable.** A category recon marks `not-applicable` (e.g. A07 in a library with no auth) is skipped and listed as such in the report.
- **Escalation.** If a scanner ends with `Confidence: low` or reports it ran out of context, retry once one step up (haiku → sonnet → opus; effort +1). Never more than once.
- **User override.** The user may force any model/effort ("use opus for A05"). Record it in `state.json` under `overrides`.
- **Cost forecast.** Before launching scanners, show the user one table with the categories, model and effort per agent, and the number of agents. Wait for confirmation.
