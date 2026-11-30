---
name: owasp-lang
description: Sets the language (English or Spanish) owasp-sentinel uses to talk to you and write reports. Usage /owasp-sentinel:owasp-lang es
argument-hint: "<en|es>"
disable-model-invocation: true
---

Set the owasp-sentinel language to `$ARGUMENTS`.

1. If the argument is not `en` or `es`, answer in both languages: "Supported languages: en, es. / Idiomas disponibles: en, es." and STOP.
2. Run, with `SCRIPTS` = `${CLAUDE_PLUGIN_ROOT}/scripts` (use `python3`, or `python` if `python3` is not available):

   ```bash
   python "SCRIPTS/findings.py" set-language <lang> --state ".owasp-sentinel/state.json"
   ```

3. If `.owasp-sentinel/findings.json` exists, regenerate the report so its headings use the new language:

   ```bash
   python "SCRIPTS/findings.py" --findings ".owasp-sentinel/findings.json" report --out ".owasp-sentinel/report.md" --state ".owasp-sentinel/state.json"
   ```

4. Confirm in the new language, in one line. Mention that findings already written keep their text until the next scan.
