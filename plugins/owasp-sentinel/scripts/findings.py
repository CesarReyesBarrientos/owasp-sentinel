#!/usr/bin/env python3
"""Deterministic state management for owasp-sentinel findings (stdlib only).

Subcommands:
  tally         Count lensed verifier votes (2 of 3) and decide which raw findings survive.
  merge         Add verified findings, assigning final ids and remapping provisional links (--keep-status for
                reused.json from memory.py, so accepted-risk survives a re-scan).
  update        Apply a recheck result after a fix group.
  accept        Mark a finding as accepted risk.
  stamp         Record the audited revision (commit, branch, dirty tree, scope) in state.json.
  report        Render report.md (grouped by category), optional SARIF, and print a summary.
  set-language  Save the conversation/report language.
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CATEGORIES = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging & Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
CATEGORIES_ES = {
    "A01": "Control de acceso roto",
    "A02": "Configuración de seguridad incorrecta",
    "A03": "Fallas en la cadena de suministro de software",
    "A04": "Fallas criptográficas",
    "A05": "Inyección",
    "A06": "Diseño inseguro",
    "A07": "Fallas de autenticación",
    "A08": "Fallas de integridad de software o datos",
    "A09": "Fallas de registro y alertas de seguridad",
    "A10": "Manejo incorrecto de condiciones excepcionales",
}
LANGUAGES = ("en", "es")
LABELS = {
    "en": {
        "title": "OWASP Top 10:2025 report", "generated": "Generated", "summary": "Summary",
        "category": "Category", "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
        "open": "Open", "closed": "Closed", "na": "not applicable", "severity": "Severity",
        "confidence": "Confidence", "status": "Status", "location": "Location", "evidence": "Evidence",
        "exploit": "Exploit scenario", "fix": "How to fix", "related": "Related", "history": "History",
        "rejected": "Rejected by verification", "reason": "Reason", "titlecol": "Title",
        "coverage": "Scope and coverage", "revision": "Revision", "dirty": "uncommitted changes included",
        "clean": "clean working tree", "unknown_rev": "not a git repository", "scope": "Scope",
        "plugin": "Plugin version", "modelcol": "Model/effort", "coveragecol": "Coverage / reason",
        "not_scanned": "not scanned", "reused": "reused", "verified": "{c} confirmed by at least 2 of 3 verifiers; {r} rejected",
        "verification": "Verification", "latent_severity": "low (latent)", "latent": "Latent",
        "latent_note": "present in shipped code but not exploitable today; fix as hardening.",
        "limits": "Static analysis only: no requests were sent to running systems. Areas listed as not reviewed may still contain issues.",
    },
    "es": {
        "title": "Reporte OWASP Top 10:2025", "generated": "Generado", "summary": "Resumen",
        "category": "Categoría", "critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja",
        "open": "Abiertos", "closed": "Cerrados", "na": "no aplica", "severity": "Severidad",
        "confidence": "Confianza", "status": "Estado", "location": "Ubicación", "evidence": "Evidencia",
        "exploit": "Escenario de explotación", "fix": "Cómo corregirlo", "related": "Relacionados",
        "history": "Historial", "rejected": "Descartados en la verificación", "reason": "Motivo",
        "titlecol": "Título",
        "coverage": "Alcance y cobertura", "revision": "Revisión", "dirty": "incluye cambios sin commit",
        "clean": "árbol de trabajo limpio", "unknown_rev": "no es un repositorio git", "scope": "Alcance",
        "plugin": "Versión del plugin", "modelcol": "Modelo/esfuerzo", "coveragecol": "Cobertura / motivo",
        "not_scanned": "no escaneada", "reused": "reutilizada", "verified": "{c} confirmados por al menos 2 de 3 verificadores; {r} descartados",
        "verification": "Verificación", "latent_severity": "baja (latente)", "latent": "Latente",
        "latent_note": "está en código que se publica, pero hoy no es explotable; corrígelo como endurecimiento.",
        "limits": "Solo análisis estático: no se enviaron peticiones a sistemas en ejecución. Las áreas marcadas como no revisadas pueden contener problemas.",
    },
}
LENSES = ("reachability", "defenses", "impact")
VERDICTS = ("confirmed", "latent", "false_positive")
CITATION = re.compile(r"\S+:\d+")
PLUGIN_JSON = Path(__file__).resolve().parents[1] / ".claude-plugin" / "plugin.json"
STATE_DIR = ".owasp-sentinel"
SEVERITIES = ["critical", "high", "medium", "low"]
CONFIDENCES = ["high", "medium", "low"]
STATUSES = ["open", "introduced", "fixed", "resolved-by", "accepted-risk"]
ACTIVE = {"open", "introduced"}
RELATIONS = {"same-root-cause", "same-location", "fix-may-affect", "duplicate-of"}
RECHECK = {"fixed", "resolved-by", "moved", "open"}
REQUIRED = ["id", "category", "title", "severity", "confidence", "location", "evidence", "exploit", "fix"]
FINAL_ID = re.compile(r"^(A(?:0[1-9]|10))-(\d{3,})$")
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
SARIF_LATENT_SCORE = "2.0"


class FindingsError(Exception):
    pass


def now_iso(value=None):
    return value or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_store(path):
    p = Path(path)
    if not p.exists():
        return {"schemaVersion": 1, "owaspEdition": "2025", "generatedAt": None, "findings": [], "rejected": []}
    store = json.loads(p.read_text(encoding="utf-8"))
    store.setdefault("findings", [])
    store.setdefault("rejected", [])
    return store


def ensure_ignored(path):
    """Make the .owasp-sentinel folder ignore itself so audit files are never committed."""
    for parent in Path(path).resolve().parents:
        if parent.name == STATE_DIR:
            ignore = parent / ".gitignore"
            if not ignore.exists():
                parent.mkdir(parents=True, exist_ok=True)
                ignore.write_text("*\n", encoding="utf-8")
            return


def write_text(path, text):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    ensure_ignored(path)
    Path(path).write_text(text, encoding="utf-8")


def save_store(path, store, now):
    store["generatedAt"] = now
    write_text(path, json.dumps(store, indent=2, ensure_ascii=False) + "\n")


def validate_finding(f):
    missing = [k for k in REQUIRED if k not in f or f[k] in (None, "")]
    if missing:
        raise FindingsError(f"finding {f.get('id', '?')}: missing fields {', '.join(missing)}")
    if f["category"] not in CATEGORIES:
        raise FindingsError(f"finding {f['id']}: unknown category {f['category']}")
    if f["severity"] not in SEVERITIES:
        raise FindingsError(f"finding {f['id']}: invalid severity {f['severity']}")
    if f["confidence"] not in CONFIDENCES:
        raise FindingsError(f"finding {f['id']}: invalid confidence {f['confidence']}")
    if not isinstance(f["location"], dict) or not f["location"].get("file"):
        raise FindingsError(f"finding {f['id']}: location.file is required")
    if "latent" in f and not isinstance(f["latent"], bool):
        raise FindingsError(f"finding {f['id']}: latent must be true or false")
    for rel in f.get("related", []):
        if rel.get("relation") not in RELATIONS:
            raise FindingsError(f"finding {f['id']}: invalid relation {rel.get('relation')}")


def tally(raw_findings, votes):
    """Keep a raw finding only when 2 lensed verifiers support it with a file:line citation.

    Returns {confirmed, rejected, needsVote}. Two `confirmed` votes keep it as exploitable: severity
    can only go down (median of confirming votes) and a non-unanimous decision lowers high
    confidence to medium. Otherwise two `confirmed`/`latent` votes keep it as latent: low severity,
    medium confidence.
    """
    by_id = {}
    for f in raw_findings:
        validate_finding(f)
        by_id[f["id"]] = f
    cast = {fid: {} for fid in by_id}
    for v in votes:
        fid, lens, verdict = v.get("id"), v.get("lens"), v.get("verdict")
        if fid not in by_id:
            raise FindingsError(f"vote references unknown finding {fid}")
        if lens not in LENSES:
            raise FindingsError(f"finding {fid}: unknown lens {lens}")
        if verdict not in VERDICTS:
            raise FindingsError(f"finding {fid}: invalid verdict {verdict}")
        if v.get("severity") and v["severity"] not in SEVERITIES:
            raise FindingsError(f"finding {fid}: invalid severity {v['severity']} in {lens} vote")
        if lens in cast[fid]:
            raise FindingsError(f"finding {fid}: two votes from lens {lens}")
        cast[fid][lens] = v

    decided, needs, support = {}, [], {}
    for fid in by_id:
        ordered = [cast[fid][lens] for lens in LENSES if lens in cast[fid]]
        cited = [v for v in ordered if CITATION.search(v.get("evidence") or "")]
        yes = [v for v in cited if v["verdict"] == "confirmed"]
        latent = [v for v in cited if v["verdict"] == "latent"]
        no = [v for v in ordered if v not in yes and v not in latent]
        support[fid] = (ordered, yes, latent, no)
        if len(yes) >= 2:
            decided[fid] = "confirmed"
        elif len(yes) + len(latent) >= 2:
            decided[fid] = "latent"
        elif len(no) >= 2:
            decided[fid] = "rejected"
        else:
            needs.append({"id": fid, "missingLenses": [lens for lens in LENSES if lens not in cast[fid]]})

    rejected, duplicates = [], {}
    for fid, decision in decided.items():
        ordered, yes, latent, no = support[fid]
        if decision == "rejected":
            reasons = []
            for v in no:
                if v["verdict"] == "confirmed":
                    reasons.append(f"{v['lens']}: confirmation without a file:line citation")
                elif v["verdict"] == "latent":
                    reasons.append(f"{v['lens']}: latent vote without a file:line citation")
                else:
                    reasons.append(f"{v['lens']}: {v.get('reason', '')}".strip())
            rejected.append({"id": fid, "reason": "; ".join(reasons)})
            continue
        targets = [v["duplicateOf"] for v in yes + latent if v.get("duplicateOf") and v["duplicateOf"] != fid]
        for target in set(targets):
            if targets.count(target) >= 2:
                duplicates[fid] = target
                rejected.append({"id": fid, "reason": f"duplicate of {target}"})
                break

    dropped = {r["id"] for r in rejected} | {n["id"] for n in needs}
    confirmed = []
    for fid, f in by_id.items():
        if decided.get(fid) not in ("confirmed", "latent") or fid in duplicates:
            continue
        ordered, yes, latent, no = support[fid]
        links, seen = [], set()
        for rel in list(f.get("related", [])) + [r for v in yes + latent for r in v.get("related", [])]:
            if rel.get("relation") not in RELATIONS:
                raise FindingsError(f"finding {fid}: invalid relation {rel.get('relation')}")
            key = (rel["id"], rel["relation"])
            if rel["id"] in dropped or rel["id"] == fid or key in seen:
                continue
            seen.add(key)
            links.append({"id": rel["id"], "relation": rel["relation"]})
        kept = dict(f)
        kept.pop("latent", None)
        if decided[fid] == "latent":
            kept["severity"], kept["confidence"], kept["latent"] = "low", "medium", True
        else:
            ranks = sorted(SEVERITIES.index(v.get("severity") or f["severity"]) for v in yes)
            median = ranks[len(ranks) // 2]
            kept["severity"] = SEVERITIES[max(SEVERITIES.index(f["severity"]), median)]
            if (latent or no) and kept["confidence"] == "high":
                kept["confidence"] = "medium"
        kept["related"] = links
        kept["verification"] = {
            "confirmed": len(yes), "latent": len(latent), "votes": len(ordered), "lenses": [v["lens"] for v in ordered],
        }
        confirmed.append(kept)
    return {"confirmed": confirmed, "rejected": rejected, "needsVote": needs}


def stamp(state, repo, scope, now=None):
    """Return a copy of state with the audited revision recorded."""
    def git(*args):
        try:
            r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout.strip() if r.returncode == 0 else None

    commit = git("rev-parse", "HEAD")
    status = git("status", "--porcelain") if commit else None
    try:
        version = json.loads(PLUGIN_JSON.read_text(encoding="utf-8")).get("version")
    except (OSError, json.JSONDecodeError):
        version = None
    new = dict(state)
    new["revision"] = {
        "commit": commit,
        "branch": git("rev-parse", "--abbrev-ref", "HEAD") if commit else None,
        "dirty": bool(status) if commit else None,
        "trackedStateFiles": (git("ls-files", "--", STATE_DIR) or "").splitlines() if commit else [],
        "scope": scope,
        "pluginVersion": version,
        "at": now_iso(now),
    }
    return new


def next_seq(store):
    seq = {c: 0 for c in CATEGORIES}
    for f in store["findings"]:
        m = FINAL_ID.match(f["id"])
        if m:
            seq[m.group(1)] = max(seq[m.group(1)], int(m.group(2)))
    for r in store["rejected"]:
        m = FINAL_ID.match(r.get("id", ""))
        if m:
            seq[m.group(1)] = max(seq[m.group(1)], int(m.group(2)))
    return seq


def merge(store, confirmed, rejected=(), now=None, default_status="open", keep_status=False):
    """Assign final ids to new findings, remap provisional links, return {provisional: final}.

    keep_status keeps an accepted-risk status; only for findings reused from scan memory, never for scanner output.
    """
    now = now_iso(now)
    for f in confirmed:
        validate_finding(f)
    seq = next_seq(store)
    for f in confirmed:
        m = FINAL_ID.match(f["id"])
        if m:
            seq[m.group(1)] = max(seq[m.group(1)], int(m.group(2)))
    mapping, final_ids = {}, []
    # Ids taken so far (store plus this batch): a repeated final id gets a fresh one, never a duplicate.
    taken = {f["id"] for f in store["findings"]}
    for f in confirmed:
        final = f["id"] if FINAL_ID.match(f["id"]) and f["id"] not in taken else None
        while final is None or final in taken:
            seq[f["category"]] += 1
            final = f"{f['category']}-{seq[f['category']]:03d}"
        taken.add(final)
        final_ids.append(final)
        mapping.setdefault(f["id"], final)
    for f, final in zip(confirmed, final_ids):
        new = dict(f)
        new["id"] = final
        new["related"] = [
            {"id": mapping.get(r["id"], r["id"]), "relation": r["relation"]} for r in f.get("related", [])
        ]
        kept = ACTIVE | {"accepted-risk"} if keep_status else ACTIVE
        new["status"] = f.get("status") if f.get("status") in kept else default_status
        new["history"] = list(f.get("history", []))
        if new["status"] == "introduced" and not any(h["event"] == "introduced" for h in new["history"]):
            new["history"].append({"at": now, "event": "introduced", "by": f.get("introducedBy", ""), "note": ""})
        store["findings"].append(new)
    for r in rejected:
        store["rejected"].append({"id": r.get("id", ""), "reason": r.get("reason", ""), "at": now})
    _link_back(store)
    return mapping


def _link_back(store):
    """Make same-root-cause and same-location links symmetric."""
    by_id = {f["id"]: f for f in store["findings"]}
    for f in store["findings"]:
        for rel in f.get("related", []):
            if rel["relation"] not in ("same-root-cause", "same-location"):
                continue
            other = by_id.get(rel["id"])
            if other is None:
                continue
            other.setdefault("related", [])
            if not any(o["id"] == f["id"] for o in other["related"]):
                other["related"].append({"id": f["id"], "relation": rel["relation"]})


def update(store, result, group, group_findings, now=None):
    """Apply a recheck result. Returns a dict of lists of ids per outcome."""
    now = now_iso(now)
    by_id = {f["id"]: f for f in store["findings"]}
    group_findings = set(group_findings)
    outcome = {"fixed": [], "resolved-by": [], "moved": [], "still-open": [], "reopened": [], "introduced": []}
    for u in result.get("updates", []):
        f = by_id.get(u.get("id"))
        if f is None:
            raise FindingsError(f"recheck references unknown finding {u.get('id')}")
        status = u.get("status")
        if status not in RECHECK:
            raise FindingsError(f"finding {f['id']}: invalid recheck status {status}")
        note = u.get("note", "")
        if status == "fixed" and f["id"] not in group_findings:
            status = "resolved-by"
        if status in ("fixed", "resolved-by"):
            if f["status"] in ACTIVE:
                f["status"] = status
                f["history"].append({"at": now, "event": status, "by": group, "note": note})
                outcome[status].append(f["id"])
        elif status == "moved":
            if not u.get("location") or not u["location"].get("file"):
                raise FindingsError(f"finding {f['id']}: moved requires a new location")
            old = f["location"]
            f["location"] = u["location"]
            if f["status"] not in ACTIVE:
                f["status"] = "open"
            f["history"].append({
                "at": now, "event": "moved", "by": group,
                "note": f"{old.get('file')}:{old.get('line')} -> {u['location']['file']}:{u['location'].get('line')}. {note}".strip(),
            })
            outcome["moved"].append(f["id"])
        elif status == "open":
            if f["status"] in ("fixed", "resolved-by"):
                f["status"] = "open"
                f["history"].append({"at": now, "event": "reopened", "by": group, "note": note})
                outcome["reopened"].append(f["id"])
            elif f["id"] in group_findings:
                f["history"].append({"at": now, "event": "fix-incomplete", "by": group, "note": note})
                outcome["still-open"].append(f["id"])
    introduced = [dict(i, status="introduced", introducedBy=group) for i in result.get("introduced", [])]
    mapping = merge(store, introduced, now=now, default_status="introduced")
    for f in store["findings"]:
        f.pop("introducedBy", None)
    outcome["introduced"] = list(mapping.values())
    return outcome


def accept(store, finding_id, reason, now=None):
    now = now_iso(now)
    for f in store["findings"]:
        if f["id"] == finding_id:
            if f["status"] not in ACTIVE:
                raise FindingsError(f"finding {finding_id} is {f['status']}, not open")
            f["status"] = "accepted-risk"
            f["history"].append({"at": now, "event": "accepted-risk", "by": "user", "note": reason})
            return f
    raise FindingsError(f"unknown finding {finding_id}")


def _sort_key(f):
    return (SEVERITIES.index(f["severity"]), f["id"])


def _loc(f):
    loc = f["location"]
    line = f":{loc['line']}" if loc.get("line") else ""
    return f"{loc['file']}{line}"


def _severity(f, t):
    return t["latent_severity"] if f.get("latent") else f["severity"]


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def category_label(cat, lang="en"):
    if lang == "es":
        return f"{cat} {CATEGORIES_ES[cat]} ({CATEGORIES[cat]})"
    return f"{cat} {CATEGORIES[cat]}"


def summary_rows(store, not_applicable=()):
    rows = []
    for cat, name in CATEGORIES.items():
        items = [f for f in store["findings"] if f["category"] == cat]
        active = [f for f in items if f["status"] in ACTIVE]
        counts = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITIES}
        closed = sum(1 for f in items if f["status"] in ("fixed", "resolved-by"))
        rows.append({
            "category": cat, "name": name, "notApplicable": cat in not_applicable,
            "active": len(active), "closed": closed, **counts,
        })
    return rows


def render_coverage(store, state, lang="en"):
    """Scope, audited revision, per-category coverage and verification stats."""
    t = LABELS[lang]
    out = [f"## {t['coverage']}", ""]
    rev = state.get("revision")
    if rev:
        if rev.get("commit"):
            tree = t["dirty"] if rev.get("dirty") else t["clean"]
            out.append(f"**{t['revision']}:** `{rev['commit'][:7]}` ({rev.get('branch') or '?'}) · {tree}")
        else:
            out.append(f"**{t['revision']}:** {t['unknown_rev']}")
        out += ["", f"**{t['scope']}:** {rev.get('scope') or '—'} · **{t['plugin']}:** {rev.get('pluginVersion') or '—'}", ""]
    out += [f"| {t['category']} | {t['status']} | {t['modelcol']} | {t['coveragecol']} |", "| --- | --- | --- | --- |"]
    categories = state.get("categories", {})
    for cat in CATEGORIES:
        c = categories.get(cat)
        label = category_label(cat, lang)
        if not c:
            out.append(f"| {label} | {t['not_scanned']} | — | — |")
            continue
        model = f"{c['model']}/{c.get('effort', '?')}" if c.get("model") else "—"
        note = _cell(c.get("coverage") or c.get("reason") or "—")
        status = t["reused"] if c.get("status") == "reused" else c.get("status", "?")
        out.append(f"| {label} | {status} | {model} | {note} |")
    voted = sum(1 for f in store["findings"] if f.get("verification"))
    out += ["", t["verified"].format(c=voted, r=len(store.get("rejected", []))), "", f"_{t['limits']}_", ""]
    return out


def render_markdown(store, not_applicable=(), include_closed=False, lang="en", state=None):
    t = LABELS[lang]
    rows = summary_rows(store, not_applicable)
    out = [f"# {t['title']}", ""]
    if store.get("generatedAt"):
        out += [f"{t['generated']}: {store['generatedAt']}", ""]
    out += [
        f"## {t['summary']}", "",
        f"| {t['category']} | {t['critical']} | {t['high']} | {t['medium']} | {t['low']} | {t['open']} | {t['closed']} |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        label = category_label(r["category"], lang)
        if r["notApplicable"]:
            out.append(f"| {label} | — | — | — | — | {t['na']} | — |")
        else:
            out.append(f"| {label} | {r['critical']} | {r['high']} | {r['medium']} | {r['low']} | {r['active']} | {r['closed']} |")
    out.append("")
    if state and (state.get("revision") or state.get("categories")):
        out += render_coverage(store, state, lang)
    for cat in CATEGORIES:
        items = [f for f in store["findings"] if f["category"] == cat]
        if not include_closed:
            items = [f for f in items if f["status"] in ACTIVE]
        if not items:
            continue
        items.sort(key=_sort_key)
        out += [
            f"## {category_label(cat, lang)}", "",
            f"| ID | {t['severity']} | {t['confidence']} | {t['status']} | {t['titlecol']} | {t['location']} |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for f in items:
            out.append(f"| {f['id']} | {_severity(f, t)} | {f['confidence']} | {f['status']} | {_cell(f['title'])} | `{_cell(_loc(f))}` |")
        out.append("")
        for f in items:
            out += [f"### {f['id']} {f['title']}", ""]
            meta = f"**{t['severity']}:** {_severity(f, t)} · **{t['confidence']}:** {f['confidence']} · **{t['status']}:** {f['status']}"
            if f.get("cwe"):
                meta += f" · **CWE:** {', '.join(f['cwe'])}"
            if f.get("verification"):
                v = f["verification"]
                meta += f" · **{t['verification']}:** {v['confirmed'] + v.get('latent', 0)}/{v['votes']}"
            symbol = f" ({f['location']['symbol']})" if f["location"].get("symbol") else ""
            out += [meta, ""]
            if f.get("latent"):
                out += [f"**{t['latent']}:** {t['latent_note']}", ""]
            out += [f"**{t['location']}:** `{_loc(f)}`{symbol}", ""]
            out += [f"**{t['evidence']}:**", "", f["evidence"], "", f"**{t['exploit']}:**", "", f["exploit"], "", f"**{t['fix']}:**", "", f["fix"], ""]
            if f.get("related"):
                links = ", ".join(f"{r['id']} ({r['relation']})" for r in f["related"])
                out += [f"**{t['related']}:** {links}", ""]
            if f.get("history"):
                out += [f"**{t['history']}:**", ""]
                out += [f"- {h['at']} {h['event']} {h.get('by', '')} {h.get('note', '')}".rstrip() for h in f["history"]]
                out.append("")
    if include_closed and store.get("rejected"):
        out += [f"## {t['rejected']}", "", f"| ID | {t['reason']} |", "| --- | --- |"]
        out += [f"| {r['id']} | {_cell(r['reason'])} |" for r in store["rejected"]]
        out.append("")
    return "\n".join(out)


def render_sarif(store):
    active = sorted((f for f in store["findings"] if f["status"] in ACTIVE), key=_sort_key)
    rules = [
        {
            "id": cat,
            "name": name.replace(" ", "").replace("&", "And"),
            "shortDescription": {"text": f"OWASP {cat}:2025 {name}"},
            "helpUri": "https://owasp.org/Top10/2025/",
        }
        for cat, name in CATEGORIES.items()
    ]
    results = []
    for f in active:
        region = {"startLine": int(f["location"]["line"])} if f["location"].get("line") else {}
        location = {"physicalLocation": {"artifactLocation": {"uri": f["location"]["file"].replace("\\", "/")}}}
        if region:
            location["physicalLocation"]["region"] = region
        latent = bool(f.get("latent"))
        results.append({
            "ruleId": f["category"],
            "level": "note" if latent else SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['id']}: {f['title']}. Fix: {f['fix']}"},
            "locations": [location],
            "partialFingerprints": {"owaspSentinelId": f["id"]},
            "properties": {
                "security-severity": SARIF_LATENT_SCORE if latent else SARIF_SCORE[f["severity"]],
                "confidence": f["confidence"],
                "tags": ["security", f"owasp-{f['category']}"] + list(f.get("cwe", [])) + (["latent"] if latent else []),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "owasp-sentinel", "informationUri": "https://owasp.org/Top10/2025/", "rules": rules}}, "results": results}],
    }


def render_summary(store, not_applicable=(), lang="en"):
    t = LABELS[lang]
    head = {"en": ("Crit", "High", "Med", "Low", "Open"), "es": ("Crít", "Alta", "Med", "Baja", "Abier")}[lang]
    lines = [f"{t['category'].ljust(44)} {head[0]:>4} {head[1]:>4} {head[2]:>4} {head[3]:>4} {head[4]:>5}"]
    for r in summary_rows(store, not_applicable):
        name = CATEGORIES_ES[r["category"]] if lang == "es" else r["name"]
        label = f"{r['category']} {name}"[:44].ljust(44)
        if r["notApplicable"]:
            lines.append(f"{label}  {t['na']}")
        else:
            lines.append(f"{label} {r['critical']:>4} {r['high']:>4} {r['medium']:>4} {r['low']:>4} {r['active']:>5}")
    return "\n".join(lines)


def _read_json(path):
    if path == "-":
        return json.loads(sys.stdin.read())
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _read_state(state_path):
    if not state_path or not Path(state_path).exists():
        return {}
    return _read_json(state_path)


def _not_applicable(state):
    return tuple(c for c, v in state.get("categories", {}).items() if v.get("status") == "not-applicable")


def resolve_language(explicit, state):
    """Explicit flag wins, then the saved preference, then English."""
    lang = explicit or state.get("language") or "en"
    if lang not in LANGUAGES:
        raise FindingsError(f"unsupported language {lang}; use one of {', '.join(LANGUAGES)}")
    return lang


def _write_state(path, state):
    write_text(path, json.dumps(state, indent=2, ensure_ascii=False) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="findings.py", description=__doc__.splitlines()[0])
    parser.add_argument("--findings", default=".owasp-sentinel/findings.json")
    parser.add_argument("--now", help="override timestamp (tests)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("merge")
    p.add_argument("--input", required=True, help="verifier output JSON ({confirmed, rejected}) or '-'")
    p.add_argument("--keep-status", action="store_true", help="keep accepted-risk (reused.json from memory.py only)")
    p = sub.add_parser("update")
    p.add_argument("--input", required=True, help="recheck output JSON or '-'")
    p.add_argument("--group", required=True)
    p.add_argument("--group-findings", required=True, help="comma-separated finding ids of the group")
    p = sub.add_parser("accept")
    p.add_argument("--id", required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("report")
    p.add_argument("--out", default=".owasp-sentinel/report.md")
    p.add_argument("--sarif")
    p.add_argument("--state", default=".owasp-sentinel/state.json")
    p.add_argument("--include-closed", action="store_true")
    p.add_argument("--lang", choices=LANGUAGES, help="report language (default: state.json language, else en)")
    p = sub.add_parser("set-language")
    p.add_argument("--state", default=".owasp-sentinel/state.json")
    p.add_argument("lang", choices=LANGUAGES)
    p = sub.add_parser("tally")
    p.add_argument("--raw", nargs="+", required=True, help="scanner outputs (list or {findings: [...]})")
    p.add_argument("--votes", nargs="*", default=[], help="verifier vote files (list or {votes: [...]})")
    p.add_argument("--out", required=True, help="verified.json, written only when every finding is decided")
    p = sub.add_parser("stamp")
    p.add_argument("--state", default=".owasp-sentinel/state.json")
    p.add_argument("--repo", default=".")
    p.add_argument("--scope", required=True)
    args = parser.parse_args(argv)

    try:
        if args.cmd == "set-language":
            state = _read_state(args.state)
            state["language"] = args.lang
            _write_state(args.state, state)
            print(f"language={args.lang}")
            return 0
        if args.cmd == "stamp":
            state = stamp(_read_state(args.state), args.repo, args.scope, now=args.now)
            _write_state(args.state, state)
            print(json.dumps(state["revision"], indent=2))
            return 0
        if args.cmd == "tally":
            raw = []
            for path in args.raw:
                data = _read_json(path)
                raw += data.get("findings", []) if isinstance(data, dict) else data
            votes = []
            for path in args.votes:
                data = _read_json(path)
                votes += data.get("votes", []) if isinstance(data, dict) else data
            result = tally(raw, votes)
            complete = not result["needsVote"]
            if complete:
                verified = {"confirmed": result["confirmed"], "rejected": result["rejected"]}
                write_text(args.out, json.dumps(verified, indent=2, ensure_ascii=False) + "\n")
            print(json.dumps({
                "complete": complete, "confirmed": len(result["confirmed"]),
                "rejected": len(result["rejected"]), "needsVote": result["needsVote"],
            }, indent=2))
            return 0
        store = load_store(args.findings)
        if args.cmd == "merge":
            data = _read_json(args.input)
            confirmed = data.get("confirmed", []) if isinstance(data, dict) else data
            rejected = data.get("rejected", []) if isinstance(data, dict) else []
            mapping = merge(store, confirmed, rejected, now=args.now, keep_status=args.keep_status)
            save_store(args.findings, store, now_iso(args.now))
            print(json.dumps({"assigned": mapping, "rejected": len(rejected)}, indent=2))
        elif args.cmd == "update":
            ids = [i.strip() for i in args.group_findings.split(",") if i.strip()]
            outcome = update(store, _read_json(args.input), args.group, ids, now=args.now)
            save_store(args.findings, store, now_iso(args.now))
            print(json.dumps(outcome, indent=2))
        elif args.cmd == "accept":
            accept(store, args.id, args.reason, now=args.now)
            save_store(args.findings, store, now_iso(args.now))
            print(f"{args.id} marked as accepted-risk")
        elif args.cmd == "report":
            state = _read_state(args.state)
            na = _not_applicable(state)
            lang = resolve_language(args.lang, state)
            write_text(args.out, render_markdown(store, na, args.include_closed, lang, state) + "\n")
            if args.sarif:
                write_text(args.sarif, json.dumps(render_sarif(store), indent=2) + "\n")
            print(render_summary(store, na, lang))
    except (FindingsError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
