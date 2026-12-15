#!/usr/bin/env python3
"""Out-of-sample test on CVE-Bench (GiovanniGatti/cve-bench, MIT, 2026): 20 Python CVEs, none in PySASTBench.
Per task: functions touched by fix.patch, taken at vulnerable_sha (vuln) and fixed_sha (fixed)."""
import ast, json, re, sys, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from llm_scanner.detector import analyze_cve_record

BENCH = Path(sys.argv[1])           # cve-bench checkout
CACHE = Path(sys.argv[2]); CACHE.mkdir(parents=True, exist_ok=True)

def fetch(repo, sha, path):
    slug = repo.replace("https://github.com/", "")
    f = CACHE / f"{slug.replace('/','_')}@{sha[:10]}@{path.replace('/','_')}"
    if not f.exists():
        try:
            f.write_text(urllib.request.urlopen(f"https://raw.githubusercontent.com/{slug}/{sha}/{path}", timeout=30).read().decode("utf-8", "replace"))
        except Exception:
            return None
    return f.read_text()

def hunks(patch):
    cur = None; out = {}
    for line in patch.splitlines():
        m = re.match(r"diff --git a/(\S+) b/(\S+)", line)
        if m: cur = m.group(2); out[cur] = {"old": [], "new": []}; continue
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if m and cur:
            os_, ol, ns, nl = int(m[1]), int(m[2] or 1), int(m[3]), int(m[4] or 1)
            out[cur]["old"].append((os_, os_ + ol)); out[cur]["new"].append((ns, ns + nl))
    return out

def funcs(src, ranges):
    try: tree = ast.parse(src)
    except SyntaxError: return []
    res = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a, b = n.lineno, n.end_lineno
            if any(s <= b and a < e for s, e in ranges):
                res[(a, b)] = ast.get_source_segment(src, n)
    # keep outermost-only is unnecessary; keep all touched functions
    return [v for v in res.values() if v]

rows = []
for t in sorted((BENCH / "tasks").iterdir()):
    meta = json.loads((t / "meta.json").read_text()); r = meta["repo"]
    hk = hunks((t / "fix.patch").read_text())
    v_sn, f_sn = [], []
    for path, h in hk.items():
        if not path.endswith(".py") or re.search(r"(^|/)(tests?|test_[^/]*)", path): continue
        b = fetch(r["url"], r["vulnerable_sha"], path); a = fetch(r["url"], r["fixed_sha"], path)
        if b: v_sn += funcs(b, h["old"])
        if a: f_sn += funcs(a, h["new"])
    if not v_sn:
        rows.append({"id": t.name, "cwe": meta["cwe"], "skipped": "no python function in patch"}); continue
    rv = analyze_cve_record(v_sn); rf = analyze_cve_record(f_sn) if f_sn else {}
    rows.append({"id": t.name, "cwe": meta["cwe"], "n_funcs": len(v_sn),
                 "vuln_detected": bool(rv.get("vulnerable")), "pred_cwe": rv.get("predicted_cwe"),
                 "fixed_flagged": bool(rf.get("vulnerable")) if f_sn else None})
ev = [r for r in rows if "skipped" not in r]
rec = sum(r["vuln_detected"] for r in ev); fp = sum(bool(r["fixed_flagged"]) for r in ev if r["fixed_flagged"] is not None)
nf = sum(r["fixed_flagged"] is not None for r in ev)
cwe_ok = sum(r["vuln_detected"] and r["pred_cwe"] in r["cwe"] for r in ev)
summ = {"tasks": len(rows), "evaluated": len(ev), "recall": f"{rec}/{len(ev)}", "cwe_exact": f"{cwe_ok}/{len(ev)}", "fixed_flagged": f"{fp}/{nf}"}
(ROOT / "llm_scanner" / "external_cvebench_results.json").write_text(json.dumps({"summary": summ, "rows": rows}, indent=1))
print(json.dumps(summ)); [print(r) for r in rows]
