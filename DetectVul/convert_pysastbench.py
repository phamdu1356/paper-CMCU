#!/usr/bin/env python3
"""Chuyển 108 trích đoạn lỗi + 83 trích đoạn đã vá của PySASTBench sang định dạng câu lệnh của DetectVul.

Dùng chính bộ dựng CFG và chuẩn hoá tên của tác giả (upstream/be/{builder,cfg,utils}.py), nên mỗi hàm thành một
danh sách câu lệnh giống dữ liệu huấn luyện. Nhãn câu lệnh (chỉ khi có cặp lỗi/vá) = câu lệnh chứa dòng bị
xoá/sửa trong diff lỗi -> vá, theo đúng quy tắc get_graph_prop của tác giả (bỏ qua def/class/docstring).

Cần Python 3.10 (code gốc dùng ast.Str):
  git clone https://github.com/hchautran/DetectVul DetectVul/upstream
  uv run --python 3.10 --with astor --with pandas --with pyarrow --with huggingface_hub python DetectVul/convert_pysastbench.py
"""
import collections, contextlib, difflib, io, json, re, sys, textwrap, types, warnings
from pathlib import Path

warnings.filterwarnings("ignore")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "upstream" / "be"))


class _Any(types.ModuleType):  # thay các thư viện nặng mà phần tách câu lệnh không dùng tới
    def __getattr__(self, k):
        if k.startswith("__"):
            raise AttributeError(k)
        return type(k, (), {})


STUBS = ["torch", "torch.utils", "torch.utils.data", "transformers", "sentence_transformers", "torch_geometric",
          "torch_geometric.data", "tqdm", "tqdm.auto", "graphviz"]
for m in STUBS:
    sys.modules[m] = _Any(m)
from utils import get_user_defined_names  # noqa: E402  (phải trước builder vì import vòng)
from builder import CFGBuilder  # noqa: E402
for m in STUBS:
    del sys.modules[m]


def functions(src, vul_lines=frozenset()):
    names = get_user_defined_names(src)
    with contextlib.redirect_stdout(io.StringIO()):
        cfg = CFGBuilder(src=src, separate=True, max_statement_len=1).build_from_src("global", src)
    queue, out = [cfg], []
    while queue:
        g = queue.pop()
        queue += list(g.functioncfgs.values())
        raw, norm, lab, lns = [], [], [], []
        for b in g:
            s = b.get_source()
            at = b.get_lineno()
            raw.append(s); norm.append(b.get_normalized_source(names)); lns.append(at)
            lab.append(int(any(l in vul_lines for l in at) and not any(w in s for w in ("docstring", "def ", "class "))))
        if any(x.strip() for x in raw):
            out.append({"name": g.name, "lines": norm, "raw_lines": raw, "label": lab, "lineno": lns})
    return out


def read(p):
    s = textwrap.dedent(p.read_text(errors="ignore"))
    return re.sub(r"(except\s+[\w.]+)\s*,\s*(\w+)\s*:", r"\1 as \2:", s)  # cú pháp Python 2 (CVE-2012-4406)


def main():
    root = HERE.parent / "PySASTBench" / "phân loại"
    recs, failed = [], []
    for vp in sorted(root.glob("*/*/chua_sua/vulnerable_excerpt.py")):
        cve, group = vp.parts[-3], vp.parts[-4]
        fp = vp.parents[1] / "da_sua" / "fixed_excerpt.py"
        v, f = read(vp), read(fp) if fp.exists() else None
        changed = set()
        if f is not None:
            for tag, i1, i2, _, _ in difflib.SequenceMatcher(None, v.splitlines(), f.splitlines(), autojunk=False).get_opcodes():
                if tag in ("replace", "delete"):
                    changed |= set(range(i1 + 1, i2 + 1))
        for kind, src in (("vul", v), ("fix", f)):
            if src is None:
                continue
            try:
                fs = functions(src, changed if kind == "vul" else frozenset())
            except Exception as e:
                failed.append((cve, kind, repr(e))); fs = []
            recs.append({"cve": cve, "group": group, "kind": kind, "has_pair": f is not None, "code": src, "functions": fs})
    print("records", collections.Counter(r["kind"] for r in recs), "failed", failed,
          "empty", [(r["cve"], r["kind"]) for r in recs if not r["functions"]])
    print("functions", sum(len(r["functions"]) for r in recs), "statements", sum(len(f["lines"]) for r in recs for f in r["functions"]),
          "vul statements", sum(sum(f["label"]) for r in recs for f in r["functions"]))

    # Rò rỉ dữ liệu: hàm (>=3 câu lệnh) của PySASTBench có xuất hiện y nguyên trong tập train không?
    import pandas as pd
    from huggingface_hub import HfApi, hf_hub_download
    key = lambda ls: "".join("".join(x.split()) for x in ls)
    for ds in ("CVEFixes", "Vudenc"):
        repo = f"DetectVul/{ds}"
        fn = [x for x in HfApi().list_repo_files(repo, repo_type="dataset") if "train-" in x][0]
        df = pd.read_parquet(hf_hub_download(repo, fn, repo_type="dataset"))
        train = {}
        for ls, lab in zip(df.raw_lines, df.label):
            train[key(ls)] = max(train.get(key(ls), 0), int(any(lab)))
        for r in recs:
            m = [train[key(f["raw_lines"])] for f in r["functions"] if len(f["lines"]) >= 3 and key(f["raw_lines"]) in train]
            r[f"in_train_{ds.lower()}"] = bool(m)
            r[f"in_train_vul_{ds.lower()}"] = bool(m and max(m))
        for k in ("vul", "fix"):
            print(ds, k, "trùng train:", sorted(r["cve"] for r in recs if r["kind"] == k and r[f"in_train_{ds.lower()}"]))
    (HERE / "data" / "pysastbench_statements.json").write_text(json.dumps(recs, ensure_ascii=False))


if __name__ == "__main__":
    main()
