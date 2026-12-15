#!/usr/bin/env python3
"""Whole-repo scan of RealworldDataset (<CVE>/<proj>-vul vs -fix). Per CVE: flagged files in vul/fix,
and the same restricted to files whose content differs between vul and fix (differential)."""
import json, os, sys, hashlib, signal
from pathlib import Path
from multiprocessing import Pool
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DS = ROOT / "data/dataset_full" / "RealworldDataset"
MAXB = 300_000

def _alarm(*_): raise TimeoutError
def scan(path):
    from llm_scanner.detector import analyze_snippet
    try:
        b = Path(path).read_bytes()
        if len(b) > MAXB: return path, None, hashlib.md5(b).hexdigest()
        signal.signal(signal.SIGALRM, _alarm); signal.alarm(10)
        r = analyze_snippet(b.decode("utf-8", "replace"))
        signal.alarm(0)
        return path, (bool(r.get("vulnerable")), r.get("predicted_cwe")), hashlib.md5(b).hexdigest()
    except Exception:
        signal.alarm(0); return path, None, None

def pyfiles(d):
    return [str(p) for p in Path(d).rglob("*.py") if p.is_file() and not p.is_symlink()]

if __name__ == "__main__":
    jobs = []; meta = {}
    for cve in sorted(p for p in DS.iterdir() if p.is_dir()):
        for side in ("vul", "fix"):
            for d in cve.glob(f"*-{side}"):
                if d.is_dir():
                    fs = pyfiles(d); meta.setdefault(cve.name, {})[side] = (d, fs); jobs += fs
    print(len(jobs), "files", flush=True)
    res = {}
    with Pool(14) as pool:
        for i, (p, r, h) in enumerate(pool.imap_unordered(scan, jobs, chunksize=64)):
            res[p] = (r, h)
            if i % 20000 == 0: print(i, flush=True)
    out = {}
    for cve, sides in meta.items():
        row = {}
        rel = {s: {os.path.relpath(f, d).split(os.sep,1)[-1]: res[f] for f in fs} for s, (d, fs) in sides.items()}
        v, x = rel.get("vul", {}), rel.get("fix", {})
        changed = [k for k in v if k in x and v[k][1] != x[k][1]] + [k for k in v if k not in x]
        fl = lambda m, ks: sum(1 for k in ks if m.get(k) and m[k][0] and m[k][0][0])
        row = {"files_vul": len(v), "files_fix": len(x), "flag_vul": fl(v, v), "flag_fix": fl(x, x),
               "changed": len(changed), "changed_flag_vul": fl(v, changed),
               "changed_flag_fix": fl(x, [k for k in changed if k in x]),
               "cwes_changed_vul": sorted({v[k][0][1] for k in changed if v[k][0] and v[k][0][0] and v[k][0][1]})}
        out[cve] = row
    (ROOT / "llm_scanner" / "fullrepo_results.json").write_text(json.dumps(out, indent=1))
    n = len(out)
    d = sum(1 for r in out.values() if r["changed_flag_vul"] > 0)
    dd = sum(1 for r in out.values() if r["changed_flag_vul"] > r["changed_flag_fix"])
    print(json.dumps({"cves": n, "changed_files_flagged_in_vul": f"{d}/{n}", "flag_drops_after_fix": f"{dd}/{n}",
          "repo_level_flag_vul": f"{sum(r['flag_vul']>0 for r in out.values())}/{n}",
          "repo_level_flag_fix": f"{sum(r['flag_fix']>0 for r in out.values())}/{n}"}))
