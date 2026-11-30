# How fixes interact

Fixing one finding can change others. The fix workflow plans for this before writing code and re-checks after.

## Interaction types

| Type | Example | What to do |
| --- | --- | --- |
| Shared root cause | 8 IDOR findings (A01) all exist because there is no ownership check helper. | Fix once at the root (a helper/middleware); mark the rest `resolved-by` after re-check. |
| Same location | An SQL injection (A05) and a swallowed exception (A10) in the same function. | Fix in one group, in one edit, or the second edit conflicts with the first. |
| Fix resolves another | Moving secrets to a vault (A04) also removes a hardcoded credential in CI (A08). | Predict it, then confirm by re-check; never mark resolved on prediction alone. |
| Fix moves another | Extracting a query into a repository class moves an A05 finding to a new file/line. | Update `location`, add a `moved` history event. |
| Fix introduces another | Adding detailed error handling (A10) leaks stack traces (A02); adding audit logs (A09) logs tokens or passwords (A04/A09); tightening CORS (A02) breaks a legitimate client. | The planner lists these risks per group; the re-check scans the diff for them. |
| Ordering dependency | A07 session changes must land before A01 role checks that read the session. | Order groups so prerequisites go first. |
| Conflicting fixes | Two fixes want different shapes for the same helper. | Merge into one group with one design, or ask the user. |

## Known cross-category pairs to check

- A01 ↔ A07: authorization reads identity; changing auth/session shape can break or bypass access checks.
- A05 ↔ A10: input validation errors must fail closed and not echo input back.
- A09 ↔ A04: new logs must not contain secrets, tokens, passwords or full personal data.
- A10 ↔ A02: error handlers must not expose stack traces, versions or internal paths in responses.
- A03 ↔ everything: upgrading a dependency can change APIs used by other fixes; upgrade first, then re-run affected tests.
- A02 ↔ A01: CORS/CSRF changes alter which origins can call protected endpoints.
- A08 ↔ A03: pinning/verifying artifacts and upgrading them must agree on versions.

## Re-check contract

After each fix group the orchestrator runs `finding-verifier` in `recheck` mode over:

1. The findings in the group → expect `fixed`.
2. Every finding the plan predicted as affected, plus every open finding with `related` links to the group or a location inside the diff → `resolved-by`, `moved`, or still `open`.
3. The diff itself, for the categories listed under "may introduce" in the plan → new findings get status `introduced`; the orchestrator gives them the next free id of their category.

Only observed results change status. Predictions without confirmation stay predictions.
