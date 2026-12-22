#!/usr/bin/env python3
"""Quét một bộ dữ liệu (định dạng pysastbench_statements.json) bằng 7 model VUDENC gốc.
Cửa sổ ~200 ký tự, bước 5, giống lúc tạo dữ liệu huấn luyện; đoạn code bị báo lỗi nếu có cửa sổ nào p > 0.5.
  DEV=cpu python VUDENC/scan.py DetectVul/data/pysastbench_statements.json VUDENC/results/pysastbench_pred_vudenc.json"""
import json, os, sys, torch
from vudenc_lib import *
from prepare import U
from gensim.utils import unpickle
DEV = os.environ.get("DEV", "cuda")
z = np.load(HERE / "work/w2v_recovered.npz"); V = {w: i + 1 for i, w in enumerate(z["words"])}
E = torch.tensor(np.trunc(np.vstack([np.zeros((1, 200), np.float32), z["vectors"]])), device=DEV)
wv = unpickle(str(HERE / "w2v/word2vec_withString10-100-200.model")).wv; full = wv.__dict__.get("key_to_index") or wv.__dict__["vocab"]
R = json.load(open(sys.argv[1])); T = []; own = []; tot = lost = 0
for i, r in enumerate(R):
    B = [c for c, _ in U["getblocks"](r["code"], [], 5, 200)] or [r["code"]]
    for c in dict.fromkeys(B):
        t = U["getTokens"](c.replace("\n", " ")); known = [x for x in t if x != " " and x in full]
        tot += len(known); lost += sum(x not in V for x in known); T.append(t); own.append(i)
X = encode(T, V); own = np.array(own); print("cửa sổ", len(X), "token có trong từ điển gốc nhưng thiếu vector: %.2f%%" % (100 * lost / tot))
out = [{"cve": r["cve"], "kind": r["kind"], "n_windows": int((own == i).sum()), "p": {}} for i, r in enumerate(R)]
for m in MODES:
    s = predict(from_h5(HERE / f"upstream/Code/model/LSTM_model_{m}.h5").to(DEV), X, E)
    for i, o in enumerate(out): o["p"][m] = round(float(s[own == i].max()), 5) if (own == i).any() else 0.0
    print(m, "lỗi", sum(o["p"][m] > .5 for o in out if o["kind"] == "vul"), "vá", sum(o["p"][m] > .5 for o in out if o["kind"] == "fix"), flush=True)
json.dump(out, open(sys.argv[2], "w")); print("bất kỳ", *(sum(max(o["p"].values()) > .5 for o in out if o["kind"] == k) for k in ("vul", "fix")))
