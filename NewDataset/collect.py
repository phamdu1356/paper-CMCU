#!/usr/bin/env python3
"""Bước 1: lấy advisory PyPI đã được GitHub duyệt (GitHub Advisory Database, CC-BY 4.0) có commit vá.
Cần `gh` đã đăng nhập (chỉ đọc). Kết quả: work/advisories.json, work/commits/*.json"""
import json,re,subprocess,sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
W=Path(__file__).resolve().parent/"work";SINCE="2025-07-01"
def gh(*a):
    for _ in range(3):
        r=subprocess.run(["gh","api",*a],capture_output=True,text=True,timeout=90)
        if r.returncode==0:return r.stdout
        if "404" in r.stderr or "422" in r.stderr:return None
    return None
def months():
    y,m=2025,7
    while (y,m)<=(2026,12):
        yield f"{y}-{m:02d}-01..{y}-{m:02d}-{31 if m in (1,3,5,7,8,10,12) else 28 if m==2 else 30}"
        y,m=(y,m+1) if m<12 else (y+1,1)
def month(r):
    t=gh("--paginate",f"advisories?ecosystem=pip&type=reviewed&per_page=100&published={r}","--jq",".[]|{ghsa_id,cve_id,published_at,severity,summary,withdrawn_at,cwes:[.cwes[].cwe_id],references}")
    assert t is not None,r
    return [json.loads(x) for x in t.splitlines()]
def commit(c):
    f=W/"commits"/(c.replace("/","__")+".json")
    if not f.exists():
        o,r,_,h=c.split("/");t=gh(f"repos/{o}/{r}/commits/{h}")
        if t is None:return
        j=json.loads(t);f.write_text(json.dumps({"sha":j["sha"],"parents":[p["sha"] for p in j["parents"]],"date":j["commit"]["committer"]["date"],"message":j["commit"]["message"],"files":[{k:x.get(k) for k in("filename","status","additions","deletions","patch","previous_filename")} for x in j["files"]]}))
if __name__=="__main__":
    (W/"commits").mkdir(parents=True,exist_ok=True)
    with ThreadPoolExecutor(6) as p:A=[a for m in p.map(month,months()) for a in m]
    A=[a for a in A if not a["withdrawn_at"]];n=len(A)
    for a in A:a["commits"]=sorted({m[1] for u in a["references"] if (m:=re.match(r"https://github\.com/([^/]+/[^/]+/commit/[0-9a-f]{7,40})",u))})
    B=[a for a in A if a["cve_id"] and len(a["commits"])==1]
    print("advisories",n,"có CVE + đúng 1 commit vá",len(B),flush=True)
    (W/"advisories.json").write_text(json.dumps(B))
    with ThreadPoolExecutor(8) as p:list(p.map(commit,sorted({c for a in B for c in a["commits"]})))
    print("commits",len(list((W/"commits").glob("*.json"))))
