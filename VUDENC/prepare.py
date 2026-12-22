#!/usr/bin/env python3
"""Tạo mẫu huấn luyện VUDENC từ dữ liệu của tác giả, dùng nguyên các hàm trong upstream/Code/myutils.py.

Mỗi file nguồn -> các cửa sổ ~200 ký tự (step=5), nhãn 1 nếu chồng lên đoạn bị commit sửa. Ghi lại repo/file của từng
mẫu để có thể chia train/test theo repo. Kết quả: work/<loại>.json
"""
import json, re, sys
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = HERE / "upstream" / "Code"
MODES = ["sql", "xss", "command_injection", "xsrf", "remote_code_execution", "path_disclosure", "open_redirect"]


def load_utils():
    """Nạp các hàm xử lý văn bản gốc mà không cần keras/PIL (phần import đầu file bị bỏ)."""
    src = (CODE / "myutils.py").read_text()
    ns = {}
    exec(compile(src[re.search(r"(?m)^def ", src).start():], "myutils.py", "exec"), ns)
    return ns


U = load_utils()


def one(job):
    repo, commit, name, source, bad = job
    allbad = [b for b in bad if -1 not in U["findposition"](b, source)]
    if not allbad:
        return []
    pos = U["findpositions"](allbad, source)
    return [(repo, commit + ":" + name, code, 1 - lab, U["getTokens"](code)) for code, lab in U["getblocks"](source, pos, 5, 200)]


def main():
    (HERE / "work").mkdir(exist_ok=True)
    modes = sys.argv[1:] or MODES
    with Pool(8) as pool:
        for m in modes:
            data, jobs = json.loads((CODE / "data" / f"plain_{m}").read_text()), []
            for r in data:
                for c in data[r]:
                    for f, x in data[r][c].get("files", {}).items():
                        if "source" in x:
                            jobs.append((r, c, f, x["source"], [b for ch in x["changes"] for b in ch["badparts"]]))
            out = [b for bs in pool.imap(one, jobs, chunksize=1) for b in bs]
            (HERE / "work" / f"{m}.json").write_text(json.dumps(out))
            n, v = len(out), sum(b[3] for b in out)
            print(f"{m}: files={len(jobs)} repos={len(data)} samples={n} vulnerable={v} ({v/n:.1%}) train70={round(.7*n)} test15={n-round(.85*n)}", flush=True)


if __name__ == "__main__":
    main()
