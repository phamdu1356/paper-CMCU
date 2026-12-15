#!/usr/bin/env python3
"""Run Bandit, Semgrep, Dlint (papers' SAST baselines) on CVE-Bench (20 CVEs, 2026) pairs.
Stages (a) patched functions (dedented) and (b) whole changed files, at vulnerable_sha / fixed_sha."""
import ast, json, re, subprocess, sys, textwrap, shutil
from pathlib import Path
BENCH, CACHE, STAGE = map(Path, sys.argv[1:4])
OUT = Path(__file__).resolve().parent / "results_sast_cvebench.json"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "llm_scanner"))

def fetch(repo, sha, path):
    f = CACHE / f"{repo.replace('https://github.com/','').replace('/','_')}@{sha[:10]}@{path.replace('/','_')}"
    return f.read_text() if f.exists() else None

def hunks(patch):
    cur=None; out={}
    for line in patch.splitlines():
        m=re.match(r"diff --git a/(\S+) b/(\S+)",line)
        if m: cur=m.group(2); out[cur]={"old":[],"new":[]}; continue
        m=re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@",line)
        if m and cur:
            o,ol,n,nl=int(m[1]),int(m[2] or 1),int(m[3]),int(m[4] or 1)
            out[cur]["old"].append((o,o+ol)); out[cur]["new"].append((n,n+nl))
    return out

def funcs(src, ranges):
    try: tree=ast.parse(src)
    except SyntaxError: return []
    return [textwrap.dedent(ast.get_source_segment(src,n) or "") for n in ast.walk(tree)
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and any(s<=n.end_lineno and n.lineno<e for s,e in ranges)]

if STAGE.exists(): shutil.rmtree(STAGE)
for t in sorted((BENCH/"tasks").iterdir()):
    meta=json.loads((t/"meta.json").read_text()); r=meta["repo"]
    for path,h in hunks((t/"fix.patch").read_text()).items():
        if not path.endswith(".py") or re.search(r"(^|/)(tests?|test_[^/]*)",path): continue
        for side,sha,key in (("vuln",r["vulnerable_sha"],"old"),("fixed",r["fixed_sha"],"new")):
            src=fetch(r["url"],sha,path)
            if not src: continue
            tag=path.replace("/","_")
            d=STAGE/"files"/t.name/side; d.mkdir(parents=True,exist_ok=True); (d/tag).write_text(src)
            d=STAGE/"funcs"/t.name/side; d.mkdir(parents=True,exist_ok=True)
            for i,f in enumerate(funcs(src,h[key])): (d/f"{tag}.{i}.py").write_text(f)

def run(tool, d):
    if tool=="bandit":
        p=subprocess.run(["uvx","bandit","-r",str(d),"-f","json","-q"],capture_output=True,text=True)
        try: return [x["filename"] for x in json.loads(p.stdout)["results"]]
        except Exception: return []
    if tool=="semgrep":
        p=subprocess.run(["uvx","semgrep","--config","p/python","--config","p/security-audit","--json","--no-git-ignore","--quiet",str(d)],capture_output=True,text=True)
        try: return [x["path"] for x in json.loads(p.stdout)["results"]]
        except Exception: return []
    p=subprocess.run(["uvx","--with","dlint","flake8","--select=DUO",str(d)],capture_output=True,text=True)
    return [l.split(":")[0] for l in p.stdout.splitlines() if ":" in l]

res={}
for mode in ("funcs","files"):
    for tool in ("bandit","semgrep","dlint"):
        hit=run(tool,STAGE/mode); 
        tasks=sorted(p.name for p in (STAGE/mode).iterdir())
        v={t for t in tasks if any(f"/{t}/vuln/" in h for h in hit)}; x={t for t in tasks if any(f"/{t}/fixed/" in h for h in hit)}
        res[f"{mode}/{tool}"]={"tasks":len(tasks),"vuln_flagged":len(v),"fixed_flagged":len(x),"vuln_ids":sorted(v)}
        print(mode,tool,len(v),"/",len(tasks),"fixed flagged",len(x),flush=True)
OUT.write_text(json.dumps(res,indent=1))
