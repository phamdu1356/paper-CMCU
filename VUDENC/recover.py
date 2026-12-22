#!/usr/bin/env python3
"""Khôi phục bảng từ -> vector word2vec (tác giả quên đăng file .npy) và cách chia test gốc.
Ghép mẫu trong tập test cuối với mẫu tự dựng qua "hình dạng" chuỗi (thứ tự lặp lại của token)."""
import json,sys,collections,numpy as np
from pathlib import Path
W=Path(__file__).resolve().parent/"work"
def shape(s):
    d={};return tuple(d.setdefault(x,len(d)) for x in s)
def run(modes):
    from gensim.utils import unpickle
    wv=unpickle(str(W.parent/"w2v"/"word2vec_withString10-100-200.model")).wv
    vocab=wv.__dict__.get("key_to_index") or wv.__dict__["vocab"]
    votes=collections.defaultdict(collections.Counter);vec={}
    D={}
    for m in modes:
        S=[(int(x[3]),[t for t in x[4] if t in vocab]) for x in json.load(open(W/f"{m}.json"))]
        z=dict(np.load(W/"ft"/f"{m}.npz"));e=np.cumsum(z["len"]);F=[z["ids"][b-n:b] for b,n in zip(e,z["len"])]
        idx=collections.defaultdict(list)
        for i,(l,s) in enumerate(S):idx[(l,shape(s))].append(i)
        keyb={i+1:v.tobytes() for i,v in enumerate(z["vectors"])}
        for i,v in enumerate(z["vectors"]):vec[v.tobytes()]=v
        n0=n1=0
        for y,s in zip(z["y"],F):
            c=idx.get((int(y),shape(s.tolist())),[])
            n0+=not c
            T={tuple(S[i][1]) for i in c}
            if len(T)==1 and len(set(s.tolist()))>=8:
                n1+=1
                for t,k in zip(next(iter(T)),s.tolist()):votes[t][keyb[k]]+=1
        print(m,"mẫu test",len(F),"không khớp hình dạng",n0,"khớp duy nhất",n1);D[m]=(S,F,keyb,z["y"])
    amb=sum(len(c)>1 for c in votes.values());tab={t:c.most_common(1)[0][0] for t,c in votes.items()}
    print("từ khôi phục",len(tab),"/",len(vocab),"từ có >1 vector",amb,"vector dùng chung",len(tab)-len(set(tab.values())))
    for m,(S,F,keyb,Y) in D.items():
        inv=collections.defaultdict(list)
        for i,(l,s) in enumerate(S):inv[(l,tuple(tab.get(t) for t in s))].append(i)
        ids=[];bad=0
        for y,s in zip(Y,F):
            c=inv.get((int(y),tuple(keyb[k] for k in s.tolist())))
            if c:ids.append(c.pop())
            else:bad+=1
        occ=sum(len(s) for _,s in S);have=sum(t in tab for _,s in S for t in s)
        print(m,"khớp chính xác",len(ids),"lệch",bad,"độ phủ token toàn tập",round(have/occ,5));np.save(W/"ft"/f"{m}_testidx.npy",np.array(ids))
    t=sorted(tab);np.savez(W/"w2v_recovered.npz",words=np.array(t,dtype=object).astype(str),vectors=np.stack([vec[tab[x]] for x in t]))
run(sys.argv[1:])
