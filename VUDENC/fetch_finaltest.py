#!/usr/bin/env python3
"""Tải tập test cuối của tác giả (Zenodo 3559841) và rút gọn: mỗi vector 200 chiều -> 1 chỉ số.

File gốc là pickle list[list[list[float]]] (tới 3,6 GB), đọc bằng bộ phân tích nhị phân thay vì pickle.load:
vector = ']' memo '(' 200x('G'+8 byte big-endian) 'e'. Kết quả: work/ft/<loại>.npz (ids, len, y, vectors).
"""
import io, mmap, pickle, sys, time, urllib.request
from pathlib import Path
import numpy as np

W = Path(__file__).resolve().parent / "work"
URL = "https://zenodo.org/records/3559841/files/{}?download=1"


class Safe(pickle.Unpickler):
    def find_class(self, m, n):
        raise pickle.UnpicklingError(f"không cho phép {m}.{n}")


def parse(path):
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as b:
        n, i = len(b), 0
        assert b[0] == 0x80; i = 2
        if b[i] == 0x95: i += 9
        table, vecs, ids, lens, depth0 = {}, [], [], [], True
        while i < n:
            c = b[i]
            if c == 0x5D:  # ']' danh sách mới
                i += 1
                m = b[i]
                i += {0x71: 2, 0x72: 5, 0x94: 1}.get(m, 0)
                if b[i] == 0x28 and b[i + 1] == 0x47:  # vector
                    v = b[i + 1:i + 1801]
                    assert len(v) == 1800 and b[i + 1801] == 0x65, i
                    k = table.get(v)
                    if k is None:
                        k = table[v] = len(vecs) + 1
                        a = np.frombuffer(v, np.uint8).reshape(200, 9)
                        assert (a[:, 0] == 0x47).all()
                        vecs.append(a[:, 1:].copy().view(">f8")[:, 0].astype(np.float32))
                    ids.append(k); lens[-1] += 1
                    i += 1802
                elif depth0:
                    depth0 = False  # danh sách ngoài cùng
                else:
                    lens.append(0)  # mẫu mới
            elif c in (0x28, 0x65, 0x61):  # '(' 'e' 'a'
                i += 1
            elif c == 0x95:
                i += 9
            elif c == 0x2E:
                break
            else:
                raise ValueError(f"opcode {c:#x} tại {i}")
    return np.array(ids, np.int32), np.array(lens, np.int32), np.array(vecs)


def fetch(name, path):
    """Tải có thử lại và nối tiếp phần dở (Zenodo hay treo kết nối)."""
    size = None
    for t in range(60):
        have = path.stat().st_size if path.exists() else 0
        if size and have == size:
            return
        try:
            q = urllib.request.Request(URL.format(name), headers={"Range": f"bytes={have}-"})
            with urllib.request.urlopen(q, timeout=60) as r:
                if r.status != 206:
                    have = 0
                size = have + int(r.headers["Content-Length"])
                with open(path, "ab" if have else "wb") as f:
                    while chunk := r.read(1 << 20):
                        f.write(chunk)
        except Exception as e:
            print(f"{name}: thử lại {t} tại {have >> 20} MB ({e})", flush=True)
            time.sleep(min(60, 5 * (t + 1)))
    raise SystemExit(f"{name}: không tải được")


for m in sys.argv[1:]:
    if (W / "ft" / f"{m}.npz").exists():
        continue
    ty = W / "ft" / f"{m}.y"
    fetch(f"{m}_dataset_finaltest_Y", ty)
    y = np.array(Safe(io.BytesIO(ty.read_bytes())).load())
    tmp = W / "ft" / f"{m}.tmp"
    fetch(f"{m}_dataset_finaltest_X", tmp)
    ids, lens, vecs = parse(tmp)
    assert len(lens) == len(y), (len(lens), len(y))
    np.savez_compressed(W / "ft" / f"{m}.npz", ids=ids, len=lens, y=1 - y, vectors=vecs)  # gốc: 0 = lỗi
    tmp.unlink(); ty.unlink()
    print(f"{m}: samples={len(y)} vulnerable={int((y == 0).sum())} vectors={len(vecs)} tokens={len(ids)}", flush=True)
print("FT_DONE")
