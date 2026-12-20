# Định nghĩa cấu trúc thư mục CVE

> **Đề tài chính:** Xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn (xem [../README.md](../README.md)).

Bản ghi này định nghĩa cách chia mỗi CVE trong `phân loại/` thành hai phần **chưa sửa** và **đã sửa**, và định nghĩa các file nằm trong đó. Định nghĩa 7 nhóm lỗ hổng nằm ở [`README.md`](README.md) và `README.md` của từng nhóm.

## Cấu trúc một CVE

```
<CVE>/
├── HO_SO_NGUON.md          # hồ sơ nguồn: CNA, CWE, advisory (có sẵn từ trước)
├── NGUON_BO_SUNG.md        # nguồn sơ cấp bổ sung đã đọc
├── sources/                # bản lưu CVE/CWE/benchmark JSON
├── chua_sua/               # MÃ CHƯA SỬA — trích từ ZIP *-vul
│   ├── vulnerable_excerpt.py
│   └── additional/*.py     # các `vul position` phụ của cùng CVE
├── da_sua/                 # MÃ ĐÃ SỬA — trích từ ZIP *-fix
│   ├── fixed_excerpt.py
│   ├── diff.patch          # unified diff giữa hai excerpt
│   └── GHI_CHU.md          # chỉ có khi dataset không cho excerpt bản vá
└── provenance.json         # truy nguyên cả hai phía
```

## Bốn định nghĩa gốc

**Chưa sửa (`chua_sua/`)** — đoạn mã lấy từ ZIP `*-vul.zip`, tức snapshot commit trước khi có bản vá, tại đúng `vul position` mà benchmark khai báo. "Chưa sửa" chỉ nghĩa là *trạng thái mã trong dataset*, không phải đánh giá mức độ nghiêm trọng.

**Đã sửa (`da_sua/`)** — đoạn mã cùng vị trí lấy từ ZIP `*-fix.zip`, tức snapshot sau khi vá. Với 98/108 CVE, hai snapshot là hai commit khác nhau (commit ghi trong comment của ZIP).

**Excerpt (đoạn trích)** — không phải toàn bộ file, mà là hàm/phương thức tại `vul position`, cắt bằng AST (gồm cả decorator) chứ không cắt theo số dòng cố định. Khoảng dòng thật được ghi trong `provenance.json`. 4 excerpt ngắn dưới 5 dòng là hàm thật ngắn trong dataset (`mysql_contains`, `_load_from_pickle`…), không phải lỗi cắt.

**provenance.json** — chứng từ truy nguyên: hash outer ZIP, hash nested ZIP, commit, member path trong ZIP, hash file nguồn, khoảng dòng excerpt, hash excerpt, cách phân giải tên hàm, và kết quả đối chiếu bản vá.

## Các trường chính trong `provenance.json`

| Trường | Ý nghĩa |
|---|---|
| `dataset.outer_zip` | md5/sha256 của `RealworldDataset.zip` (md5 `ee786a8c…`, sha256 `b273fb8f…`) |
| `dataset.extracted_root` | thư mục nguồn trên đĩa |
| `benchmark` | CWE, nhóm, project, version, `vul position` nguyên văn từ CSV |
| `primary.nested_zip` | tên/ hash/ commit/ topdir của ZIP con chứa mã |
| `primary.member` | đường dẫn file bên trong ZIP con |
| `primary.source_file` | hash + số dòng file nguồn đầy đủ |
| `primary.excerpt` | khoảng dòng, hash excerpt, có bị cắt không |
| `primary.verification` | file khai báo có đổi giữa hai snapshot không, bản vá có nằm trong excerpt không |
| `additional_positions` | các vị trí khác của cùng CVE (33 CVE có nhiều hơn một) |
| `files` | hash của mọi file bàn giao trong `chua_sua/` và `da_sua/` |

## Cách kiểm chứng excerpt là mã thật

Cắt lại đúng khoảng dòng trong file nguồn rồi băm SHA-256 phải bằng `excerpt.sha256`. Đã kiểm **108/108** CVE khớp. Provenance cũng ghi hash outer ZIP và nested ZIP, nên có thể đối chiếu tiếp ngược về dataset gốc.

## Đối chiếu hai phía

| Nhóm | CVE | Có excerpt bản vá | Chỉ có `GHI_CHU.md` |
|---|---:|---:|---:|
| `path_traversal` | 29 | 23 | 6 |
| `cross-site_scripting` | 22 | 19 | 3 |
| `code_injection` | 20 | 16 | 4 |
| `Deserialization` | 10 | 7 | 3 |
| `sql_injection` | 10 | 7 | 3 |
| `OS_Command_Injection` | 9 | 8 | 1 |
| `Command_Injection` | 8 | 5 | 3 |
| **Tổng** | **108** | **85** | **23** |

23 CVE không có `fixed_excerpt.py` vì hai lý do: **10 CVE** dataset không phát hành ZIP bản vá (CVE-2023-30605, CVE-2024-11662, CVE-2024-27763, CVE-2024-37058/37059/37060/37061, CVE-2024-5187, CVE-2024-5926, CVE-2025-27787), và **13 CVE** có ZIP bản vá nhưng thay đổi không nằm trong đoạn excerpt tại `vul position` khai báo — trong đó 8 CVE file khai báo không đổi giữa hai snapshot, 5 CVE bản vá nằm ở hàm/file khác (chi tiết ở `_dieu_phoi/sample_findings.md`).

## Giới hạn cần nhớ

- `chua_sua/` và `da_sua/` là **mã trong dataset**, không phải bản dựng từ upstream khác.
- 13 CVE có `vul position` không trỏ đúng chỗ bản vá; excerpt vẫn là mã thật tại vị trí khai báo, nhưng không nên dùng làm nhãn "dòng bị sửa".
- Dataset không kèm split train/test; 108 CVE là một tập phẳng, chia nhóm chỉ theo cột `Type` của CSV.
- Mọi con số trong bảng trên tính từ `provenance.json` hiện có trong workspace, không lấy từ paper.
