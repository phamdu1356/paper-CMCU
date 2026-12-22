#!/usr/bin/env python3
"""Đếm hàm trong test của DetectVul trùng y nguyên hoặc gần trùng với train (bỏ khoảng trắng): python DetectVul/check_overlap.py"""
from datasets import load_dataset
import collections
for n in ("DetectVul/CVEFixes","DetectVul/Vudenc"):
    d=load_dataset(n); print("\n==",n,d["train"].column_names)
    raw="raw_lines" if "raw_lines" in d["train"].column_names else "lines"
    k=lambda ls:"".join("".join(x.split()) for x in ls)
    for col in (raw,"lines"):
        T=collections.defaultdict(set)
        for ls,l in zip(d["train"][col],d["train"]["label"]): T[k(ls)].add(any(l))
        t=[(k(ls),any(l),len(ls)) for ls,l in zip(d["test"][col],d["test"]["label"])]
        for v in (True,False):
            s=[x for x in t if x[1]==v]; m=[x for x in s if x[0] in T]
            print(col,"test lỗi" if v else "test an toàn",len(s),"trùng y nguyên train",len(m),f"{len(m)/len(s):.1%}")
    # gần trùng: Jaccard tập câu lệnh thô, hàm >=3 câu lệnh
    S=[frozenset("".join(x.split()) for x in ls) for ls in d["train"][raw]]; L=[any(l) for l in d["train"]["label"]]
    inv=collections.defaultdict(list)
    for i,s in enumerate(S):
        for x in s: inv[x].append(i)
    for v in (True,False):
        c=tot=0; same=0
        for ls,l in zip(d["test"][raw],d["test"]["label"]):
            if any(l)!=v or len(ls)<3: continue
            q=frozenset("".join(x.split()) for x in ls); tot+=1; cnt=collections.Counter(i for x in q if len(inv[x])<2000 for i in inv[x])
            b=max(((len(q&S[i])/len(q|S[i]),i) for i,_ in cnt.most_common(30)),default=(0,-1))
            if b[0]>=.8: c+=1; same+=L[b[1]]==v
        print("gần trùng >=0.8 (>=3 câu lệnh)","lỗi" if v else "an toàn",f"{c}/{tot} = {c/tot:.1%}, trong đó cùng nhãn {same}")
