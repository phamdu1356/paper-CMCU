#!/usr/bin/env python3
"""Quét một bộ dữ liệu bằng trọng số DetectVul đã train: python DetectVul/scan.py <trọng số.pt> <dữ liệu.json> <kết quả.json>"""
import json, sys, torch
from run_detectvul import *
sd = torch.load(sys.argv[1], map_location="cpu", weights_only=True)
n = next(v.shape[0] for k, v in sd.items() if k.endswith("classifier.weight"))
m = DetectBERT(n); m.load_state_dict(sd); m = m.to("cuda").float()
o = predict_pysast(m, sys.argv[2], "cuda"); json.dump(o, open(sys.argv[3], "w"))
print(*(sum(any(p > 0 for f in x["functions"] for p in f["pred"]) for x in o if x["kind"] == k) for k in ("vul", "fix")))
