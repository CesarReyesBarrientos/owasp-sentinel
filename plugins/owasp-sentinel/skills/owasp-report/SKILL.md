---
name: owasp-report
description: Shows the current OWASP findings grouped by category, regenerates report.md and SARIF, and marks findings as accepted risk. Speaks English or Spanish.
argument-hint: "[A01 | all | accept <id> <reason>] [--lang en|es]"
disable-model-invocation: true
---

**Language: before your first message, resolve the language with `REFS/language.md` (explicit request → saved `state.json` → the user's message). Every message to the user uses it. The user can switch at any time.**

Resolve once: `REFS` = `${CLAUDE_PLUGIN_ROOT}/references`, `SCRIPTS` = `${CLAUDE_PLUGIN_ROOT}/scripts`, `STATE` = `.owasp-sentinel/`. Run scripts with `python3`, or `python` if `python3` is not available. Arguments: `$ARGUMENTS`.

If `STATE/findings.json` does not exist, tell the user to run `/owasp-sentinel:owasp-scan` first and STOP.

## Modes

- **No argument or a category:** regenerate the report and show the summary.

  ```bash
  python "SCRIPTS/findings.py" --findings "STATE/findings.json" report --out "STATE/report.md" --sarif "STATE/report.sarif" --state "STATE/state.json"
  ```

  Show the summary table, then the active findings of the requested category (or of every category) as `ID · severity · title · file:line`, highest severity first. End by asking which ones to fix (`/owasp-sentinel:owasp-fix ...`).

- **`all`:** same, adding `--include-closed` so fixed, resolved, accepted and rejected findings appear in `report.md`.

- **`accept <id> <reason>`:** confirm with the user that this finding will stay unfixed, then run:

  ```bash
  python "SCRIPTS/findings.py" --findings "STATE/findings.json" accept --id <id> --reason "<reason>"
  ```

  and regenerate the report.

- **`--lang en|es`:** save the language (`findings.py set-language <lang> --state "STATE/state.json"`) and regenerate the report in it.
