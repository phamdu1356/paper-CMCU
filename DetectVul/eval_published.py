#!/usr/bin/env python3
"""Chấm trọng số DetectVul do chính tác giả công bố (HuggingFace DetectVul/DetectVul) bằng cùng hàm evaluate của run_detectvul.py.
  python eval_published.py --out out/published [--pysast a.json --pycve b.json]
Chấm cả train lẫn test: nếu split của trọng số (2023) khác split đang công bố (2024) thì test có thể đã nằm trong dữ liệu train của họ."""
import argparse, json, os, torch
from datasets import load_dataset
from huggingface_hub import snapshot_download
from transformers import AutoModel, AutoTokenizer
import run_detectvul as R

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="out/published"); ap.add_argument("--pysast"); ap.add_argument("--pycve"); ap.add_argument("--revision", default=None)
ap.add_argument("--synthetic"); ap.add_argument("--skip_test", action="store_true")
ap.add_argument("--only", nargs="*", default=["cvefixes", "vudenc"])
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True); R.AMP = False
root = snapshot_download("DetectVul/DetectVul", revision=a.revision, allow_patterns=["models/*"]); res = {"snapshot": os.path.basename(root)}
for name in a.only:
    d = f"{root}/models/mpnet_{name}_w_masked"; cfg = json.load(open(f"{d}/classifier/config.json"))
    sd = torch.load(f"{d}/classifier/pytorch_model.bin", map_location="cpu", weights_only=True)
    n = sd["classifier.weight"].shape[0]
    m = R.DetectBERT(n, num_layers=cfg["num_hidden_layers"], heads=cfg["num_attention_heads"], max_lines=cfg["max_position_embeddings"])
    miss = m.model.load_state_dict(sd, strict=False)
    m.tokenizer = AutoTokenizer.from_pretrained(f"{d}/embs"); m.embs_model = AutoModel.from_pretrained(f"{d}/embs", use_safetensors=False)
    m = m.cuda().float(); ds = load_dataset(R.HF[name])
    vs = m.tokenizer.vocab_size
    r = {"labels": n, "layers": cfg["num_hidden_layers"], "missing": miss.missing_keys, "unexpected": miss.unexpected_keys,
         "vocab_size": vs, "len_tokenizer": len(m.tokenizer), "id_VAR_0": m.tokenizer.convert_tokens_to_ids("VAR_0")}
    print(name, r, flush=True)
    for s in () if a.skip_test else ("test", "train"):
        r[s] = R.evaluate(m, ds[s], "cuda", n); print(name, s, {k: round(v["f1"], 4) for k, v in r[s].items()}, flush=True)
    m.eval(); res[name] = r
    for tag, p in (("pysastbench", a.pysast), ("pycve2026", a.pycve), ("synthetic", a.synthetic)):
        if p: json.dump(R.predict_pysast(m, p, "cuda"), open(f"{a.out}/{tag}_pred_detectvul_{name}_published.json", "w"))
    if not a.skip_test: json.dump(res, open(f"{a.out}/results_published.json", "w"), indent=2)
print("DONE")
