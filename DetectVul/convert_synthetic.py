#!/usr/bin/env python3
"""Chuyển 240 file tổng hợp của PySASTBench (120 cặp lỗi/đã vá, 6 nhóm CWE) sang định dạng câu lệnh của DetectVul.
Dùng lại functions() của convert_pysastbench.py; comment trong file (có thể lộ đáp án) không đi vào câu lệnh.
  uv run --python 3.10 --with astor --with pandas --with pyarrow --with huggingface_hub python DetectVul/convert_synthetic.py"""
import difflib, json
from convert_pysastbench import HERE, functions, read

root = HERE.parent / "PySASTBench/baselines/PySASTBench/SyntheticDataset"; out = []
for vp in sorted(root.glob("*/*_vul.py")):
    v, f = read(vp), read(vp.with_name(vp.name.replace("_vul.py", "_fix.py"))); ch = set()
    for t, i, j, _, _ in difflib.SequenceMatcher(None, v.splitlines(), f.splitlines(), autojunk=False).get_opcodes():
        if t in ("replace", "delete"): ch |= set(range(i + 1, j + 1))
    for kind, src in (("vul", v), ("fix", f)):
        try: fs = functions(src, ch if kind == "vul" else frozenset())
        except Exception as e: fs = []; print("lỗi", vp.name, kind, repr(e)[:120])
        out.append({"cve": vp.name[:-7], "group": "CWE-" + vp.parent.name, "kind": kind, "has_pair": True, "code": src, "functions": fs})
print("bản ghi", len(out), "rỗng", [(r["cve"], r["kind"]) for r in out if not r["functions"]], "hàm", sum(len(r["functions"]) for r in out),
      "câu lệnh", sum(len(f["lines"]) for r in out for f in r["functions"]), "câu lệnh lỗi", sum(sum(f["label"]) for r in out for f in r["functions"]))
print("có dấu # trong câu lệnh:", sum("#" in l for r in out for f in r["functions"] for l in f["lines"]))
(HERE / "data/pysast_synthetic_statements.json").write_text(json.dumps(out, ensure_ascii=False))
