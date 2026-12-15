#!/usr/bin/env python3
"""Run Bandit/Semgrep/Dlint on PySASTBench SyntheticDataset (authors' own benchmark: <id>_vul.py / <id>_fix.py)."""
import json, subprocess, sys, shutil
from pathlib import Path
SRC = Path(sys.argv[1]); OUT = Path(__file__).resolve().parent / "results_sast_synthetic.json"
files = sorted(SRC.glob("*/*.py"))
ids = sorted({f.stem.rsplit("_",1)[0] for f in files})
def run(tool):
    d = str(SRC)
    if tool=="bandit":
        p=subprocess.run(["uvx","bandit","-r",d,"-f","json","-q"],capture_output=True,text=True)
        return [x["filename"] for x in json.loads(p.stdout)["results"]]
    if tool=="semgrep":
        p=subprocess.run(["uvx","semgrep","--config","p/python","--config","p/security-audit","--json","--no-git-ignore","--quiet",d],capture_output=True,text=True)
        return [x["path"] for x in json.loads(p.stdout)["results"]]
    p=subprocess.run(["uvx","--with","dlint","flake8","--select=DUO",d],capture_output=True,text=True)
    return [l.split(":")[0] for l in p.stdout.splitlines() if ":" in l]
res = {}
for tool in ("bandit","semgrep","dlint"):
    hit = {Path(h).name for h in run(tool)}
    v = [i for i in ids if f"{i}_vul.py" in hit]; x = [i for i in ids if f"{i}_fix.py" in hit]
    res[tool] = {"cases": len(ids), "vul_detected": len(v), "fix_flagged": len(x),
                 "recall": round(len(v)/len(ids),4), "fix_fpr": round(len(x)/len(ids),4)}
    print(tool, res[tool], flush=True)
OUT.write_text(json.dumps(res, indent=1))
