#!/usr/bin/env python3
"""Quét một bộ dữ liệu bằng model CWEdetect: nguyên đoạn code và từng hàm.
  python CWEdetect/scan.py DetectVul/data/pysastbench_statements.json CWEdetect/results/pysastbench_pred_cwedetect.json"""
import json, sys, torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from eval_model import T, generate, label
M = "floxihunter/codegen-mono-CWEdetect"
tok = AutoTokenizer.from_pretrained(M); m = AutoModelForCausalLM.from_pretrained(M, dtype=torch.float16).cuda().eval()
I = json.load(open(__file__.rsplit("/", 1)[0] + "/dataset.json"))[0]["instruction"]; R = json.load(open(sys.argv[1]))
no, yes = tok(" No").input_ids[0], tok(" CWE").input_ids[0]
def prompt(code):
    ids = tok(code).input_ids[:1900]  # cửa sổ của model là 2048 token
    return T.format(i=I, x=tok.decode(ids))
flat = [(i, None, r["code"]) for i, r in enumerate(R)] + [(i, j, "\n".join(x.rstrip("\n") for x in f["raw_lines"])) for i, r in enumerate(R) for j, f in enumerate(r["functions"])]
P = [prompt(c) for *_, c in flat]; G = generate(m, tok, P, bs=4)
@torch.no_grad()
def score(p):
    l = m(**tok(p, return_tensors="pt").to("cuda")).logits[0, -1].float(); return float(torch.sigmoid(l[yes] - l[no]))
out = [{"cve": r["cve"], "kind": r["kind"], "functions": []} for r in R]
for (i, j, _), p, g in zip(flat, P, G):
    e = {"pred": label(g), "p_vul": round(score(p), 5), "raw": g}
    if j is None: out[i]["excerpt"] = e
    else: out[i]["functions"].append(e)
json.dump(out, open(sys.argv[2], "w"), ensure_ascii=False)
for k in ("vul", "fix"):
    o = [x for x in out if x["kind"] == k]; print(k, len(o), "nguyên đoạn", sum(bool(x["excerpt"]["pred"]) for x in o), "từng hàm", sum(any(f["pred"] for f in x["functions"]) for x in o), "không ra nhãn", sum(x["excerpt"]["pred"] is None for x in o))
