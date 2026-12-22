#!/usr/bin/env python3
"""So sánh mọi model trên cùng một bộ dữ liệu, cùng một bộ chỉ số.
  python3 compare_models.py            # cả pysastbench và pycve2026
Đọc <bài>/results/<bộ>_pred_<model>.json, ghi comparison_<bộ>.json. Một đoạn code bị coi là "lỗi" nếu có ít nhất
1 câu lệnh (DetectVul) / 1 hàm (CWEdetect) / 1 cửa sổ (VUDENC) / 1 cảnh báo (SAST) là lỗi."""
import json, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = {"synthetic": "DetectVul/data/pysast_synthetic_statements.json", "pysastbench": "DetectVul/data/pysastbench_statements.json", "pycve2026": "NewDataset/data/pycve2026.json"}


def auc(pos, neg):
    return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg)) if pos and neg else None


def file_metrics(KEY, flag, score, drop=frozenset(), ci=True):
    v = [c for c, k in KEY if k == "vul" and c not in drop]
    f = [c for c, k in KEY if k == "fix" and c not in drop]
    tp, fp = sum(flag[c, "vul"] for c in v), sum(flag[c, "fix"] for c in f)
    p, r = tp / (tp + fp) if tp + fp else 0.0, tp / len(v)
    o = {"detected": f"{tp}/{len(v)}", "recall": r, "fixed_flagged": f"{fp}/{len(f)}", "fpr": fp / len(f),
         "precision": p, "f1": 2 * p * r / (p + r) if p + r else 0.0, "recall_minus_fpr": r - fp / len(f),
         "pairs_correct": f"{sum(flag[c, 'vul'] and not flag[c, 'fix'] for c in f)}/{len(f)}",
         "pairs_reversed": f"{sum(flag[c, 'fix'] and not flag[c, 'vul'] for c in f)}/{len(f)}"}
    if score:
        o["auc"] = auc([score[c, "vul"] for c in v], [score[c, "fix"] for c in f])
        o["pair_ranking"] = sum((score[c, "vul"] > score[c, "fix"]) + .5 * (score[c, "vul"] == score[c, "fix"]) for c in f) / len(f)
        if ci:  # bootstrap theo CVE
            g, b, fs = random.Random(0), [], set(f)
            for _ in range(400):
                s = g.choices(v, k=len(v)); b.append(auc([score[c, "vul"] for c in s], [score[c, "fix"] for c in s if c in fs]))
            b.sort(); o["auc_ci95"] = [b[10], b[389]]
    return o


def statement_metrics(RECS, pred):
    """Mức câu lệnh trên các CVE có cặp vá; câu lệnh lặp giữa khối 'global' và hàm chỉ tính 1 lần."""
    tp = fp = fn = 0
    for r, o in zip(RECS, pred):
        if not r["has_pair"]:
            continue
        seen = {}
        for f, g in zip(r["functions"], o["functions"]):
            for ln, raw, y, p in zip(f["lineno"], f["raw_lines"], f["label"], g["pred"]):
                a = seen.setdefault((tuple(ln), raw), [0, 0])
                a[0] |= y; a[1] |= int(p > 0)
        for y, p in seen.values():
            tp += y and p; fp += (not y) and p; fn += y and not p
    p, r = tp / (tp + fp) if tp + fp else 0.0, tp / (tp + fn)
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0, "n_vulnerable": tp + fn}


def main(ds):
    RECS = json.loads((ROOT / DATA[ds]).read_text()); KEY = [(r["cve"], r["kind"]) for r in RECS]; runs = []; DET = {}

    def load(path):
        p = ROOT / path.format(ds)
        if not p.exists():
            return None
        o = json.loads(p.read_text()); assert [(x["cve"], x["kind"]) for x in o] == KEY, path
        return o

    def add(name, o, flag, score, train=None, st=None, detail=None):
        k = lambda x: (x["cve"], x["kind"])
        runs.append((name, {k(x): bool(flag(x)) for x in o}, {k(x): score(x) for x in o} if score else None, train, st))
        DET[name] = {k(x): detail(x) for x in o} if detail else {}
    if o := load("NewDataset/results/{}_pred_sast.json"):
        add("Bandit", o, lambda x: x["bandit"], None, detail=lambda x: " ".join(x["bandit"])); add("Semgrep", o, lambda x: x["semgrep"], None, detail=lambda x: " ".join(x["semgrep"]))
        add("Bandit hoặc Semgrep", o, lambda x: x["bandit"] or x["semgrep"], None, detail=lambda x: " ".join(x["bandit"] + x["semgrep"]))
    for t, sfx in (("cvefixes", ""), ("vudenc", ""), ("cvefixes", "_published"), ("vudenc", "_published")):
        if o := load("DetectVul/results/{}_pred_detectvul_" + t + sfx + ".json"):
            add(f"DetectVul / {t}" + (" (trọng số tác giả)" if sfx else ""), o, lambda x: any(q > 0 for f in x["functions"] for q in f["pred"]),
                lambda x: max(q for f in x["functions"] for q in f["p_vul"]), t, statement_metrics(RECS, o),
                lambda x: "; ".join(f"{f['name']}: {sum(p > 0 for p in f['pred'])}/{len(f['pred'])} câu lệnh" for f in x["functions"]))
    if o := load("VUDENC/results/{}_pred_vudenc.json"):
        G = {r["cve"]: r["group"] for r in RECS}
        M = {"path_traversal": "path_disclosure", "cross-site_scripting": "xss", "code_injection": "remote_code_execution", "Deserialization": "remote_code_execution",
             "sql_injection": "sql", "OS_Command_Injection": "command_injection", "Command_Injection": "command_injection"}
        add("VUDENC (bất kỳ trong 7 model)", o, lambda x: max(x["p"].values()) > .5, lambda x: max(x["p"].values()), "vudenc", detail=lambda x: " ".join(f"{m}={p:.2f}" for m, p in x["p"].items()) + f" | {x['n_windows']} cửa sổ")
        add("VUDENC (model đúng nhóm lỗi)", o, lambda x: x["p"][M[G[x["cve"]]]] > .5, lambda x: x["p"][M[G[x["cve"]]]], "vudenc", detail=lambda x: f"model {M[G[x['cve']]]} p={x['p'][M[G[x['cve']]]]:.3f}")
    if o := load("CWEdetect/results/{}_pred_cwedetect.json"):
        add("CWEdetect (từng hàm)", o, lambda x: any(f["pred"] for f in x["functions"]), lambda x: max(f["p_vul"] for f in x["functions"]), detail=lambda x: " ".join(str(f["pred"] or "No") for f in x["functions"]))
        add("CWEdetect (nguyên đoạn)", o, lambda x: x["excerpt"]["pred"], lambda x: x["excerpt"]["p_vul"], detail=lambda x: x["excerpt"]["raw"].strip().split("\n")[0][:120])
    out = {}
    for name, flag, sc, t, st in runs:
        leak = {r["cve"] for r in RECS if t and r.get(f"in_train_{t}")}
        out[name] = {"all": file_metrics(KEY, flag, sc), "statement": st,
                     "without_train_overlap": {"dropped": sorted(leak), **file_metrics(KEY, flag, sc, leak, False)} if leak else None,
                     "by_group": {g: "{}/{}".format(sum(flag[r["cve"], "vul"] for r in RECS if r["kind"] == "vul" and r["group"] == g), sum(r["kind"] == "vul" and r["group"] == g for r in RECS)) for g in sorted({r["group"] for r in RECS})},
                     "detected_cves": sorted(c for (c, k), x in flag.items() if k == "vul" and x)}
    import csv, re
    L = ROOT / "logs" / ds; L.mkdir(parents=True, exist_ok=True); G = {r["cve"]: (r["group"], r.get("repo", "")) for r in RECS}
    for name, flag, sc, t, st in runs:
        with open(L / (re.sub(r"[^\w]+", "_", name).strip("_") + ".csv"), "w", newline="") as fh:
            w = csv.writer(fh); w.writerow(["cve", "loai_doan_code", "nhom_loi", "repo", "ket_luan_tool", "diem", "dung_sai", "chi_tiet"])
            for c, k in KEY:
                f = flag[c, k]; ok = f == (k == "vul")
                w.writerow([c, "co_loi" if k == "vul" else "da_va", G[c][0], G[c][1], "BAO_LOI" if f else "khong_loi",
                            f"{sc[c, k]:.4f}" if sc else "", "dung" if ok else ("bo_sot" if k == "vul" else "bao_nham"), DET[name].get((c, k), "")])
    (ROOT / f"comparison_{ds}.json").write_text(json.dumps(out, ensure_ascii=False, indent=1))
    print(f"\n== {ds} ==\n{'model':34} {'lỗi':>8} {'vá báo nhầm':>12} {'P':>6} {'F1':>6} {'AUC [95%]':>20} {'cặp đúng/ngược':>16}")
    for n, m in out.items():
        for tag, a in (("", m["all"]), ("  - bỏ CVE trùng train", m["without_train_overlap"])):
            if a:
                u = f"{a['auc']:.3f}" + (" [{:.2f}-{:.2f}]".format(*a["auc_ci95"]) if "auc_ci95" in a else "") if "auc" in a else "-"
                print(f"{tag or n:34} {a['detected']:>8} {a['fixed_flagged']:>12} {a['precision']:6.1%} {a['f1']:6.1%} {u:>20} {a['pairs_correct'].split('/')[0]:>9}/{a['pairs_reversed'].split('/')[0]}")
        if m["statement"]:
            print("   mức câu lệnh:", {k: round(v, 3) for k, v in m["statement"].items()})


if __name__ == "__main__":
    for d in sys.argv[1:] or DATA:
        main(d)
