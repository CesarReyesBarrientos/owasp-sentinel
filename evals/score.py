#!/usr/bin/env python3
"""Score an owasp-sentinel findings.json against a fixture's expected.json (stdlib only).

Recall counts required expected vulnerabilities found (optional ones only add credit when
found). A finding inside a decoy range that matches no expected item is a decoy hit.
Findings that match nothing are "unexpected": either noise or a real issue the fixture
does not list, so review them before counting them as false positives.

Latent items (`"latent": true` in expected.json) are weak code that is not exploitable today;
latentCorrect counts those whose matching finding was also reported as latent, and
downgradedToLatent lists findings reported as latent on items that are exploitable.
"""
import argparse
import json
import sys
from pathlib import Path

ACTIVE = {"open", "introduced"}


def norm(path):
    p = str(path).replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def same_file(finding_file, expected_file):
    f, e = norm(finding_file), norm(expected_file)
    return f == e or f.endswith("/" + e)


def distance(line, lines):
    start, end = lines
    if line is None:
        return 0
    if start <= line <= end:
        return 0
    return start - line if line < start else line - end


def score(expected, findings):
    tol = expected.get("lineTolerance", 3)
    items = expected["expected"]
    decoys = expected.get("decoys", [])
    active = [f for f in findings if f.get("status", "open") in ACTIVE]
    matched, duplicates, decoy_hits, unexpected, downgraded = {}, [], [], [], []
    latent_items = {i["id"] for i in items if i.get("latent")}

    for f in sorted(active, key=lambda x: x["id"]):
        loc = f.get("location") or {}
        line = loc.get("line")
        candidates = []
        for item in items:
            for place in item["locations"]:
                if not same_file(loc.get("file", ""), place["file"]):
                    continue
                d = distance(line, place["lines"])
                if d <= tol:
                    category_ok = f.get("category") in [item["category"]] + item.get("alsoAccept", [])
                    candidates.append((d, not category_ok, item["id"] in matched, item["id"], category_ok))
        if candidates:
            candidates.sort()
            d, _, already, item_id, category_ok = candidates[0]
            if already:
                duplicates.append({"finding": f["id"], "expected": item_id})
            else:
                latent = bool(f.get("latent"))
                matched[item_id] = {"finding": f["id"], "categoryOk": category_ok, "category": f.get("category"),
                                    "latent": latent}
                if latent and item_id not in latent_items:
                    downgraded.append({"finding": f["id"], "expected": item_id})
            continue
        hit = next((dc for dc in decoys if same_file(loc.get("file", ""), dc["file"])
                    and distance(line, dc["lines"]) <= 1), None)
        if hit:
            decoy_hits.append({"finding": f["id"], "decoy": hit["id"], "why": hit["why"]})
        else:
            unexpected.append({"finding": f["id"], "category": f.get("category"), "file": loc.get("file"), "line": line,
                               "title": f.get("title")})

    required = [i for i in items if not i.get("optional")]
    found_required = [i for i in required if i["id"] in matched]
    missed = [{"id": i["id"], "category": i["category"], "title": i["title"]} for i in required if i["id"] not in matched]
    per_category = {}
    for i in required:
        c = per_category.setdefault(i["category"], {"expected": 0, "found": 0})
        c["expected"] += 1
        c["found"] += i["id"] in matched
    reported = len(matched) + len(decoy_hits) + len(unexpected)
    return {
        "recall": round(len(found_required) / len(required), 3) if required else 1.0,
        "found": len(found_required),
        "required": len(required),
        "optionalFound": sum(1 for i in items if i.get("optional") and i["id"] in matched),
        "categoryAccuracy": round(sum(m["categoryOk"] for m in matched.values()) / len(matched), 3) if matched else None,
        "decoyHits": decoy_hits,
        "precisionUpperBound": round(len(matched) / reported, 3) if reported else None,
        "latentCorrect": sum(1 for i in latent_items if matched.get(i, {}).get("latent")),
        "latentExpected": len(latent_items),
        "downgradedToLatent": downgraded,
        "missed": missed,
        "duplicates": duplicates,
        "unexpected": unexpected,
        "perCategory": dict(sorted(per_category.items())),
        "matched": matched,
    }


def render(result):
    lines = [
        f"Recall: {result['found']}/{result['required']} ({result['recall']:.0%})",
        f"Optional found: {result['optionalFound']}",
        f"Category accuracy: {result['categoryAccuracy'] if result['categoryAccuracy'] is not None else '—'}",
        f"Decoy hits (false positives): {len(result['decoyHits'])}",
        f"Unexpected findings (review): {len(result['unexpected'])}",
        f"Duplicates: {len(result['duplicates'])}",
        f"Latent: {result['latentCorrect']}/{result['latentExpected']} reported as latent",
        f"Downgraded to latent (informational): {len(result['downgradedToLatent'])}",
        "",
        "Category  Found/Expected",
    ]
    lines += [f"{cat}       {c['found']}/{c['expected']}" for cat, c in result["perCategory"].items()]
    if result["missed"]:
        lines += ["", "Missed:"] + [f"  {m['id']} {m['category']} {m['title']}" for m in result["missed"]]
    if result["decoyHits"]:
        lines += ["", "Decoy hits:"] + [f"  {d['finding']} -> {d['decoy']} ({d['why']})" for d in result["decoyHits"]]
    if result["downgradedToLatent"]:
        lines += ["", "Downgraded to latent:"] + [f"  {d['finding']} -> {d['expected']}" for d in result["downgradedToLatent"]]
    if result["unexpected"]:
        lines += ["", "Unexpected:"] + [f"  {u['finding']} {u['category']} {u['file']}:{u['line']} {u['title']}" for u in result["unexpected"]]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expected", required=True)
    parser.add_argument("--findings", required=True, help=".owasp-sentinel/findings.json from a scan of the fixture")
    parser.add_argument("--json", help="also write the full result to this path")
    parser.add_argument("--min-recall", type=float, help="exit 1 when recall is below this value (0-1)")
    parser.add_argument("--max-decoy-hits", type=int, help="exit 1 when decoy hits exceed this number")
    args = parser.parse_args(argv)
    try:
        expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))
        store = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = score(expected, store.get("findings", []))
    print(render(result))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    failed = []
    if args.min_recall is not None and result["recall"] < args.min_recall:
        failed.append(f"recall {result['recall']} < {args.min_recall}")
    if args.max_decoy_hits is not None and len(result["decoyHits"]) > args.max_decoy_hits:
        failed.append(f"decoy hits {len(result['decoyHits'])} > {args.max_decoy_hits}")
    if failed:
        print("\nFAILED: " + "; ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
