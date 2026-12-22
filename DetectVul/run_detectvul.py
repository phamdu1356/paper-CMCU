#!/usr/bin/env python3
"""Tái hiện DetectVul (Tran et al., FGCS 2025) — phát hiện lỗ hổng mức câu lệnh cho Python.

Kiến trúc giữ đúng code gốc https://github.com/hchautran/DetectVul (be/DetectBERT.py, be/utils.py):
  * Bộ mã hoá câu lệnh: sentence-transformers/all-mpnet-base-v2, thêm token VAR_0..299, FUNC_0..99,
    CLASS_0..99 (add_token), che (mask) các token thêm vào, lấy CLS của từng câu lệnh (max_length=128).
  * Bộ phân loại: BertModel 3 lớp, 12 head, nhận chuỗi embedding câu lệnh -> nhãn từng câu lệnh.
  * Loss: CrossEntropy có trọng số lớp 'balanced'; AdamW lr=1e-5; 1 hàm / bước, tích luỹ gradient 4.
Khác biệt có chủ đích (để đánh giá công bằng):
  * Code gốc dùng tập test làm validation; ở đây tách 10% train làm validation để chọn epoch tốt nhất,
    sau đó báo cáo trên test.
  * fit() gốc bị lỗi (unpack dict từ run_test) nên viết lại vòng lặp huấn luyện.

Dữ liệu: HuggingFace DetectVul/CVEFixes và DetectVul/Vudenc (công bố bởi tác giả).

Chạy:  python run_detectvul.py --dataset cvefixes --epochs 20 --out /content/out
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time

import numpy as np
import torch
import torch.nn as nn
from datasets import load_dataset
from sklearn.metrics import f1_score, precision_score, recall_score, accuracy_score
from sklearn.utils.class_weight import compute_class_weight
from transformers import AutoModel, AutoTokenizer, BertConfig, BertModel, BertPreTrainedModel

HF = {"cvefixes": "DetectVul/CVEFixes", "vudenc": "DetectVul/Vudenc"}
ENCODER = "sentence-transformers/all-mpnet-base-v2"


class BertForLineClassification(BertPreTrainedModel):
    def __init__(self, config):
        super().__init__(config)
        self.bert = BertModel(config, add_pooling_layer=False)
        self.dropout = nn.Dropout(config.hidden_dropout_prob)
        self.classifier = nn.Linear(config.hidden_size, config.num_labels)
        self.post_init()

    def forward(self, inputs_embeds):
        out = self.bert(inputs_embeds=inputs_embeds)[0]
        return self.classifier(self.dropout(out))


class DetectBERT(nn.Module):
    def __init__(self, num_labels, num_layers=3, heads=12, max_lines=1024):
        super().__init__()
        self.tokenizer = AutoTokenizer.from_pretrained(ENCODER)
        self.tokenizer.add_tokens([f"VAR_{i}" for i in range(300)])
        self.tokenizer.add_tokens([f"FUNC_{i}" for i in range(100)])
        self.tokenizer.add_tokens([f"CLASS_{i}" for i in range(100)])
        self.embs_model = AutoModel.from_pretrained(ENCODER)
        self.embs_model.resize_token_embeddings(len(self.tokenizer))
        cfg = BertConfig(vocab_size=1, num_attention_heads=heads, hidden_size=self.embs_model.config.hidden_size,
                         num_hidden_layers=num_layers, max_position_embeddings=max_lines, num_labels=num_labels)
        self.model = BertForLineClassification(cfg)

    def forward(self, lines, device):
        inp = self.tokenizer(lines, padding=True, truncation=True, max_length=128, return_tensors="pt").to(device)
        # masked=True trong code gốc: bỏ chú ý tới các token VAR_/FUNC_/CLASS_ thêm vào
        mask = torch.where(inp.input_ids < self.tokenizer.vocab_size, inp.attention_mask, 0)
        cls = self.embs_model(input_ids=inp.input_ids, attention_mask=mask).last_hidden_state[:, 0]
        return self.model(inputs_embeds=cls.unsqueeze(0))[0]  # [n_lines, num_labels]


def evaluate(model, ds, device, num_labels):
    model.eval()
    vp, vt = [], []          # giao thức gốc: chỉ hàm có >=1 câu lệnh lỗi, macro F1 đa lớp
    ap, at = [], []          # mọi hàm: nhị phân mức câu lệnh (lỗi / không lỗi)
    fp_, ft = [], []         # mức hàm: hàm có câu lệnh nào bị dự đoán lỗi không
    with torch.no_grad(), torch.autocast("cuda", dtype=torch.bfloat16):
        for s in ds:
            if not s["lines"]:
                continue
            pred = model(s["lines"], device).float().argmax(-1).cpu().numpy()
            lab = np.array(s["label"][: len(pred)])
            if lab.any():
                vp += pred.tolist(); vt += lab.tolist()
            ap += (pred > 0).astype(int).tolist(); at += (lab > 0).astype(int).tolist()
            fp_.append(int(pred.any())); ft.append(int(lab.any()))
    labels = list(range(num_labels))
    r = {
        "paper_protocol_macro": {
            "f1": f1_score(vt, vp, average="macro", labels=labels, zero_division=0),
            "precision": precision_score(vt, vp, average="macro", labels=labels, zero_division=0),
            "recall": recall_score(vt, vp, average="macro", labels=labels, zero_division=0),
            "n_statements": len(vt),
        },
        "statement_binary_all_functions": {
            "f1": f1_score(at, ap, zero_division=0), "precision": precision_score(at, ap, zero_division=0),
            "recall": recall_score(at, ap, zero_division=0), "n_statements": len(at),
        },
        "function_binary": {
            "f1": f1_score(ft, fp_, zero_division=0), "precision": precision_score(ft, fp_, zero_division=0),
            "recall": recall_score(ft, fp_, zero_division=0), "accuracy": accuracy_score(ft, fp_),
            "n_functions": len(ft),
        },
    }
    model.train()
    return r


def predict_pysast(model, path, device):
    """Dự đoán thô từng câu lệnh trên PySASTBench (file do convert_pysastbench.py tạo)."""
    model.eval()
    out = []
    with torch.no_grad(), torch.autocast("cuda", dtype=torch.bfloat16):
        for r in json.load(open(path)):
            fs = []
            for f in r["functions"]:
                p = model(f["lines"][:1024], device).float().softmax(-1).cpu().numpy()
                fs.append({"name": f["name"], "pred": p.argmax(-1).tolist(), "p_vul": [round(float(1 - x[0]), 5) for x in p]})
            out.append({"cve": r["cve"], "kind": r["kind"], "functions": fs})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=list(HF), required=True)
    ap.add_argument("--epochs", type=int, default=20)
    ap.add_argument("--lr", type=float, default=1e-5)
    ap.add_argument("--accum", type=int, default=4)
    ap.add_argument("--layers", type=int, default=3)
    ap.add_argument("--max_hours", type=float, default=99.0, help="dừng sau số giờ này (an toàn chi phí)")
    ap.add_argument("--out", default="out")
    ap.add_argument("--pysast_json", default=None, help="DetectVul/data/pysastbench_statements.json")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--limit", type=int, default=0, help="chạy thử: chỉ dùng N mẫu mỗi split")
    a = ap.parse_args()
    random.seed(a.seed); np.random.seed(a.seed); torch.manual_seed(a.seed)
    os.makedirs(a.out, exist_ok=True)
    device = "cuda"
    t0 = time.time()

    ds = load_dataset(HF[a.dataset])
    split = ds["train"].train_test_split(test_size=0.1, seed=a.seed)
    train, valid, test = split["train"], split["test"], ds["test"]
    if a.limit:
        train, valid, test = (x.select(range(min(a.limit, len(x)))) for x in (train, valid, test))
    y = np.concatenate([np.array(l) for l in ds["train"]["label"]])
    classes = np.unique(y)
    num_labels = int(classes.max()) + 1
    cw = torch.tensor(compute_class_weight("balanced", classes=classes, y=y), dtype=torch.float, device=device)
    print(f"{a.dataset}: train={len(train)} valid={len(valid)} test={len(test)} labels={num_labels} cw={cw.tolist()}", flush=True)

    model = DetectBERT(num_labels, num_layers=a.layers).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr)
    loss_fn = nn.CrossEntropyLoss(weight=cw)
    history, best, best_state, best_epoch = [], -1.0, None, 0
    log = open(os.path.join(a.out, f"history_{a.dataset}.jsonl"), "w")

    for ep in range(1, a.epochs + 1):
        order = np.random.permutation(len(train))
        tot, n = 0.0, 0
        opt.zero_grad()
        for k, i in enumerate(order, 1):
            s = train[int(i)]
            if not s["lines"]:
                continue
            with torch.autocast("cuda", dtype=torch.bfloat16):
                logits = model(s["lines"], device)
            lab = torch.tensor(s["label"][: logits.shape[0]], device=device)
            loss = loss_fn(logits.float(), lab) / a.accum
            loss.backward()
            tot += loss.item() * a.accum; n += 1
            if k % a.accum == 0:
                opt.step(); opt.zero_grad()
            if k % 1000 == 0:
                print(f"  ep{ep} step {k}/{len(train)} loss={tot/n:.4f} t={(time.time()-t0)/60:.1f}m", flush=True)
        opt.step(); opt.zero_grad()
        v = evaluate(model, valid, device, num_labels)
        rec = {"epoch": ep, "train_loss": tot / max(n, 1), "valid": v, "minutes": (time.time() - t0) / 60}
        history.append(rec); log.write(json.dumps(rec) + "\n"); log.flush()
        score = v["paper_protocol_macro"]["f1"]
        print(f"EPOCH {ep} loss={rec['train_loss']:.4f} valid macroF1={score:.4f} "
              f"stmtF1={v['statement_binary_all_functions']['f1']:.4f} funcF1={v['function_binary']['f1']:.4f} "
              f"t={rec['minutes']:.1f}m", flush=True)
        if score > best:
            best = score
            best_state = {k: t.detach().to("cpu", copy=True) for k, t in model.state_dict().items()}
            best_epoch = ep
        if (time.time() - t0) / 3600 > a.max_hours:
            print("max_hours reached, stopping", flush=True)
            break

    last_test = evaluate(model, test, device, num_labels)
    model.load_state_dict(best_state)
    best_test = evaluate(model, test, device, num_labels)
    torch.save({k: t.half() if t.is_floating_point() else t for k, t in best_state.items()},
               os.path.join(a.out, f"detectvul_{a.dataset}_best.pt"))
    if a.pysast_json:
        with open(os.path.join(a.out, f"pysastbench_pred_detectvul_{a.dataset}.json"), "w") as f:
            json.dump(predict_pysast(model, a.pysast_json, device), f)
    result = {
        "paper": "DetectVul: A statement-level code vulnerability detection for Python (FGCS 2025)",
        "dataset": HF[a.dataset], "encoder": ENCODER, "layers": a.layers, "lr": a.lr, "accum": a.accum,
        "epochs_run": len(history), "best_epoch_by_valid": best_epoch,
        "test_at_best_valid_epoch": best_test, "test_at_last_epoch": last_test,
        "gpu": torch.cuda.get_device_name(0), "total_minutes": (time.time() - t0) / 60,
    }
    with open(os.path.join(a.out, f"results_{a.dataset}.json"), "w") as f:
        json.dump(result, f, indent=2)
    print("RESULT", json.dumps(result), flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
