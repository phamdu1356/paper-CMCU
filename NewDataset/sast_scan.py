#!/usr/bin/env python3
"""Bandit + Semgrep (p/python, p/security-audit) trên một bộ dữ liệu; có bất kỳ cảnh báo nào = báo lỗi.
  python NewDataset/sast_scan.py <dữ liệu.json> <kết quả.json>"""
import json, subprocess, sys, tempfile
from pathlib import Path
R = json.load(open(sys.argv[1]))
with tempfile.TemporaryDirectory() as t:
    for i, r in enumerate(R): Path(t, f"f{i:04d}.py").write_text(r["code"])
    jb = subprocess.Popen(["uvx", "-q", "bandit==1.9.4", "-r", t, "-f", "json", "-q"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    s = subprocess.run(["uvx", "-q", "semgrep==1.185.0", "scan", "--metrics=off", "--config", "p/python", "--config", "p/security-audit", "--json", "-q", "--no-git-ignore", t], capture_output=True, text=True)
    b = json.loads(jb.communicate()[0]); s = json.loads(s.stdout); num = lambda p: int(Path(p).stem[1:])
    B, S = {}, {}
    for x in b["results"]: B.setdefault(num(x["filename"]), []).append(x["test_id"])
    for x in s["results"]: S.setdefault(num(x["path"]), []).append(x["check_id"].split(".")[-1])
    print("bandit không đọc được", len(b["errors"]), "semgrep lỗi", len({e.get("path") for e in s["errors"]}))
out = [{"cve": r["cve"], "kind": r["kind"], "bandit": B.get(i, []), "semgrep": S.get(i, [])} for i, r in enumerate(R)]
json.dump(out, open(sys.argv[2], "w"), indent=0)
for n in ("bandit", "semgrep"): print(n, *(sum(bool(o[n]) for o in out if o["kind"] == k) for k in ("vul", "fix")))
