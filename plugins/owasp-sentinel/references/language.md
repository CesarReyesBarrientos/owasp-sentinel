# Language

The plugin speaks English and Spanish. Every skill applies this rule from its very first message.

## Resolving the language

1. If the user explicitly asks for a language in this conversation ("in English", "en español", `/owasp-sentinel:owasp-lang es`), use it and save it: `python "<SCRIPTS>/findings.py" set-language <en|es>`.
2. Else, if `.owasp-sentinel/state.json` has `language`, use it.
3. Else, detect it from the user's latest message: Spanish → `es`, anything else → `en`. Do not save a detected language; only explicit choices are saved.

The user can switch at any moment. When they do, answer from that message on in the new language and save it.

## What follows the language

| Content | Language |
| --- | --- |
| Messages to the user (questions, plans, progress, summaries, errors) | Resolved language |
| `report.md` headings and category names | Resolved language (`findings.py report` reads `state.json`) |
| Finding prose written by agents (`title`, `evidence`, `exploit`, `fix`, history notes, plan `summary`/`behaviorChange`) | Resolved language at the time it is written; pass `language` to every subagent |
| JSON keys, enum values (`critical`, `open`, `same-root-cause`), ids, CWE ids, file paths | Always English, never translated |
| Code, code comments, test names written by `fix-writer` | The audited project's existing convention; English if there is none |
| OWASP category names | Official English name; in Spanish add the translation, e.g. `A01 Control de acceso roto (Broken Access Control)` |

Findings written before a language switch keep their original prose; regenerate the report to translate headings. Re-running the scan rewrites finding prose in the new language.

Use neutral, professional wording in both languages (no regional slang).
