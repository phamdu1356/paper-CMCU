"""GPT-OSS-20B on the full PySASTBench excerpt dataset (108 CVE, vul + fix) on Colab.

Same prompt / decoding as the 10-CVE smoke test (gpt_oss_20b_10cve_smoke.json):
reasoning=medium, greedy, max_new_tokens=1500, code truncated to 12000 chars.
Differences: batched generation (left padding, auto-halving on OOM) and a per-item
JSONL checkpoint at /content/gpt_oss_20b_full.jsonl so a rerun resumes.

Expects /content/CVE_dataset.zip (upload of "phân loại/CVE dataset.zip").
Writes /content/gpt_oss_20b_full.json (summary + per-CVE rows).
"""
import collections, glob, json, os, re, time, zipfile

import torch
from huggingface_hub import snapshot_download
from transformers import AutoModelForCausalLM, AutoTokenizer

MODEL_ID = "openai/gpt-oss-20b"
REASONING = "medium"
MAX_NEW = 1500
BATCH = int(os.environ.get("GPTOSS_BATCH", "8"))
CKPT = "/content/gpt_oss_20b_full.jsonl"
OUT = "/content/gpt_oss_20b_full.json"

# ---------- data ----------
if not os.path.isdir("/content/cve"):
    zipfile.ZipFile("/content/CVE_dataset.zip").extractall("/content/cve")
samples = []
for vp in glob.glob("/content/cve/**/sample/vulnerable_excerpt.py", recursive=True):
    d = os.path.dirname(vp)
    fp = os.path.join(d, "fixed_excerpt.py")
    samples.append(dict(
        cve=os.path.basename(os.path.dirname(d)),
        group=os.path.basename(os.path.dirname(os.path.dirname(d))),
        vul=open(vp, errors="ignore").read(),
        fix=open(fp, errors="ignore").read() if os.path.exists(fp) else None,
    ))
samples.sort(key=lambda s: s["cve"])
print("Loaded", len(samples), "CVE, with fix:", sum(s["fix"] is not None for s in samples),
      dict(collections.Counter(s["group"] for s in samples)), flush=True)

# ---------- model ----------
if "model" not in globals():
    os.environ["HF_HUB_ENABLE_HF_TRANSFER"] = "1"
    LOCAL = snapshot_download(MODEL_ID, max_workers=16, local_dir="/content/gpt-oss-20b",
                              allow_patterns=["*.safetensors", "*.json", "*.txt", "*.jinja"])
    tok = AutoTokenizer.from_pretrained(LOCAL)
    model = AutoModelForCausalLM.from_pretrained(LOCAL, torch_dtype="auto", device_map="auto")
tok.padding_side = "left"
if tok.pad_token is None:
    tok.pad_token = tok.eos_token
print("GPU:", torch.cuda.get_device_name(0),
      "mem used %.1f GB" % (torch.cuda.memory_allocated() / 1e9), flush=True)

CLASSES = ["path_traversal", "cross-site_scripting", "code_injection", "Deserialization",
           "sql_injection", "OS_Command_Injection", "Command_Injection", "none"]
SYS = (
    "You are a Python security auditor. Analyse the code and decide whether it contains a security vulnerability. "
    "Categories: " + ", ".join(CLASSES) + ". Use 'none' if the code is safe. "
    'Reply ONLY with JSON: {"vulnerable": true|false, "category": "<one category>", "line": <int or null>, "reason": "<short>"}'
)


def prompt(code):
    msgs = [{"role": "system", "content": SYS + f"\nReasoning: {REASONING}"},
            {"role": "user", "content": "```python\n" + code[:12000] + "\n```"}]
    return tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)


def parse(txt):
    final = txt.split("<|channel|>final<|message|>")[-1]
    m = re.search(r"\{.*\}", final, re.S)
    try:
        r = json.loads(m.group(0))
        r["parse_error"] = False
        return r
    except Exception:
        return {"vulnerable": False, "category": "none", "parse_error": True,
                "reason": "parse_error:" + final[-160:]}


def generate(texts):
    enc = tok(texts, return_tensors="pt", padding=True, add_special_tokens=False).to(model.device)
    with torch.no_grad():
        out = model.generate(**enc, max_new_tokens=MAX_NEW, do_sample=False, pad_token_id=tok.pad_token_id)
    gen = out[:, enc["input_ids"].shape[1]:]
    return [tok.decode(g, skip_special_tokens=False) for g in gen], [int((g != tok.pad_token_id).sum()) for g in gen]


# ---------- jobs (resume from checkpoint) ----------
done = {}
if os.path.exists(CKPT):
    for line in open(CKPT):
        r = json.loads(line)
        done[(r["cve"], r["side"])] = r
jobs = [(s["cve"], side, s[side]) for s in samples for side in ("vul", "fix")
        if s[side] is not None and (s["cve"], side) not in done]
jobs.sort(key=lambda j: len(tok(prompt(j[2]), add_special_tokens=False)["input_ids"]))
print(f"{len(done)} done, {len(jobs)} to run, batch={BATCH}", flush=True)

t0, i, bs = time.time(), 0, BATCH
with open(CKPT, "a") as ck:
    while i < len(jobs):
        chunk = jobs[i:i + bs]
        try:
            ts = time.time()
            texts, ntoks = generate([prompt(c) for _, _, c in chunk])
        except torch.cuda.OutOfMemoryError:
            torch.cuda.empty_cache()
            if bs == 1:
                raise
            bs = max(1, bs // 2)
            print("OOM -> batch", bs, flush=True)
            continue
        for (cve, side, _), txt, n in zip(chunk, texts, ntoks):
            r = parse(txt)
            rec = dict(cve=cve, side=side, pred=r.get("vulnerable"), cat=r.get("category"),
                       line=r.get("line"), reason=r.get("reason"), parse_error=r["parse_error"],
                       gen_tokens=n, hit_max=n >= MAX_NEW)
            done[(cve, side)] = rec
            ck.write(json.dumps(rec) + "\n")
        ck.flush()
        i += len(chunk)
        print(f"[{i}/{len(jobs)}] batch={len(chunk)} {time.time()-ts:.0f}s  total {time.time()-t0:.0f}s", flush=True)

# ---------- metrics ----------
rows = []
for s in samples:
    v, f = done[(s["cve"], "vul")], done.get((s["cve"], "fix"))
    rows.append(dict(cve=s["cve"], group=s["group"], vul_pred=v["pred"], vul_cat=v["cat"],
                     vul_reason=v["reason"], fix_pred=f["pred"] if f else None,
                     fix_cat=f["cat"] if f else None,
                     parse_errors=int(v["parse_error"]) + int(bool(f and f["parse_error"]))))
n = len(rows)
nfix = sum(r["fix_pred"] is not None for r in rows)
tp = sum(r["vul_pred"] is True for r in rows)
tp_cat = sum(r["vul_pred"] is True and r["vul_cat"] == r["group"] for r in rows)
fp = sum(r["fix_pred"] is True for r in rows)
per_group = {}
for g in sorted({r["group"] for r in rows}):
    rg = [r for r in rows if r["group"] == g]
    per_group[g] = dict(cve=len(rg), detected=sum(r["vul_pred"] is True for r in rg),
                        right_type=sum(r["vul_pred"] is True and r["vul_cat"] == g for r in rg),
                        with_fix=sum(r["fix_pred"] is not None for r in rg),
                        fp_on_fix=sum(r["fix_pred"] is True for r in rg))
summary = dict(
    model=MODEL_ID, hardware=torch.cuda.get_device_name(0) + " (Google Colab)", reasoning=REASONING,
    max_new_tokens=MAX_NEW, decoding="greedy, batched (left padding)", num_cves=n,
    duration_seconds=round(time.time() - t0, 1),
    recall=f"{tp}/{n} ({100*tp/n:.1f}%)", right_type_recall=f"{tp_cat}/{n} ({100*tp_cat/n:.1f}%)",
    fp_on_fix=f"{fp}/{nfix} ({100*fp/nfix:.1f}%)",
    parse_errors=sum(r["parse_errors"] for r in rows),
    hit_max_tokens=sum(r["hit_max"] for r in done.values()),
    per_group=per_group, results=rows)
json.dump(summary, open(OUT, "w"), indent=1, ensure_ascii=False)
print("\nDONE", json.dumps({k: summary[k] for k in
      ("recall", "right_type_recall", "fp_on_fix", "parse_errors", "hit_max_tokens")}), flush=True)
for g, v in per_group.items():
    print(f"  {g:22s} {v}", flush=True)
