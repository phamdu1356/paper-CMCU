#!/usr/bin/env python3
"""Bước 3: áp dụng duyệt tay, bỏ xung đột nhãn, kiểm tra trùng dữ liệu huấn luyện, xuất cùng định dạng với PySASTBench.
  uv run --python 3.10 --with astor --with pandas --with pyarrow --with huggingface_hub python NewDataset/build_dataset.py"""
import collections,difflib,json,sys
from pathlib import Path
H=Path(__file__).resolve().parent;sys.path.insert(0,str(H.parent/"DetectVul"))
from convert_pysastbench import functions
R=json.loads((H/"work/candidates.json").read_text());M=json.loads((H/"manual_review.json").read_text());log=collections.OrderedDict()
assert set(M["exclude"])|set(M["drop_functions"])<={r["cve"] for r in R}
K=[]
for r in R:
    if r["cve"] in M["exclude"]:log[r["cve"]]="duyệt tay: "+M["exclude"][r["cve"]];continue
    d=M["drop_functions"].get(r["cve"],[]);r["functions"]=[f for f in r["functions"] if f["name"] not in d]
    r["vul"]="\n\n".join(f["vul"] for f in r["functions"]);r["fix"]="\n\n".join(f["fix"] for f in r["functions"]);K.append(r)
# cùng một hàm ở 2 CVE: bản "đã vá" của CVE trước vẫn còn lỗi của CVE sau -> chỉ giữ CVE sau
last={}
for r in sorted(K,key=lambda r:r["commit_date"]):
    for f in r["functions"]:
        k=(r["repo"].lower(),f["file"],f["name"])
        if k in last:log[last[k]]=f"cùng hàm {f['name']} với {r['cve']} (vá sau)"
        last[k]=r["cve"]
K=[r for r in K if r["cve"] not in log];out=[]
for r in K:
    v,f=r["vul"],r["fix"];ch=set()
    for t,i,j,_,_ in difflib.SequenceMatcher(None,v.splitlines(),f.splitlines(),autojunk=False).get_opcodes():
        if t in("replace","delete"):ch|=set(range(i+1,j+1))
    try:two=[(k,s,functions(s,ch if k=="vul" else frozenset())) for k,s in(("vul",v),("fix",f))]
    except Exception as e:log[r["cve"]]=f"bộ dựng CFG (Python 3.10) lỗi: {e!r}"[:120];continue
    if not all(x[2] for x in two):log[r["cve"]]="bộ dựng CFG không ra câu lệnh";continue
    for k,s,fs in two:out.append({**{x:r[x] for x in("cve","ghsa","group","cwes","severity","published","repo","commit","parent","commit_date","summary")},"files":[[x["file"],x["name"]] for x in r["functions"]],"kind":k,"has_pair":True,"code":s,"functions":fs})
import pandas as pd
from huggingface_hub import HfApi,hf_hub_download
key=lambda L:"".join("".join(x.split()) for x in L);ln=lambda L:frozenset("".join(l.split()) for x in L for l in x.split("\n") if len(l.strip())>8)
for ds in("CVEFixes","Vudenc"):
    ex=set();inv=collections.defaultdict(set);S=[]
    for fn in[x for x in HfApi().list_repo_files(f"DetectVul/{ds}",repo_type="dataset") if x.endswith(".parquet")]:
        for L in pd.read_parquet(hf_hub_download(f"DetectVul/{ds}",fn,repo_type="dataset")).raw_lines:
            ex.add(key(L));s=ln(L)
            for l in s:inv[l].add(len(S))
            S.append(s)
    hit=[]
    for r in out:
        b=0;e=False
        for f in r["functions"]:
            if len(f["lines"])<3:continue
            e|=key(f["raw_lines"]) in ex;s=ln(f["raw_lines"]);c=collections.Counter(i for l in s for i in inv.get(l,()))
            b=max([b]+[n/len(s|S[i]) for i,n in c.most_common(20)])
        r[f"in_train_{ds.lower()}"]=bool(e or b>=.8);r[f"max_jaccard_{ds.lower()}"]=round(b,2)
        if r[f"in_train_{ds.lower()}"]:hit.append((r["cve"],r["kind"],e,round(b,2)))
    print(ds,"trùng/gần trùng:",hit)
(H/"data").mkdir(exist_ok=True);(H/"data/pycve2026.json").write_text(json.dumps(out,ensure_ascii=False,indent=0));(H/"data/excluded.json").write_text(json.dumps(log,ensure_ascii=False,indent=1))
print(json.dumps({k:v for k,v in log.items() if not v.startswith("duyệt")},ensure_ascii=False,indent=1))
v=[r for r in out if r["kind"]=="vul"];print("cặp",len(v),"repo",len({r["repo"] for r in v}),collections.Counter(r["group"] for r in v))
print("hàm",sum(len(r["functions"]) for r in out),"câu lệnh",sum(len(f["lines"]) for r in out for f in r["functions"]),"câu lệnh lỗi",sum(sum(f["label"]) for r in v for f in r["functions"]),"dòng trung vị",sorted(len(r["code"].splitlines()) for r in v)[len(v)//2],"ngày vá",min(r["commit_date"] for r in v),max(r["commit_date"] for r in v))
