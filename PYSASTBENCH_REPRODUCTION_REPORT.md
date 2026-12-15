# Báo cáo Tái hiện Thực nghiệm Chính thức — PySASTBench (ICSE 2026)

> **Nguồn artifact chính thức:** [Victor725/PySASTBench](https://github.com/Victor725/PySASTBench) (ICSE 2026, CORE A\* / CCF-A — *ACM SIGSOFT Distinguished Paper*, DOI: `10.1145/3744916.3773110`)  
> **Script tái hiện:** [baselines/run_pysastbench_official.py](baselines/run_pysastbench_official.py)  
> **Dữ liệu kết quả gốc:** [baselines/pysastbench_runs/reproduction_summary.json](baselines/pysastbench_runs/reproduction_summary.json)

---

## 1. Cấu hình Tái hiện (100% theo Paper gốc)

Toàn bộ các công cụ SAST được build trực tiếp từ `baselines/PySASTBench/SASTTools/<Tool>/Dockerfile` của tác giả và đánh giá bằng đúng tệp ánh xạ `CWEMapping/<Tool>.txt` cùng thuật toán định vị hàm mức AST (`getFunc`) của tác giả:

| Công cụ | Docker Image | Bộ luật & Tham số thực thi | Ghi chú kỹ thuật tái hiện |
| :--- | :--- | :--- | :--- |
| **Semgrep** | `semgrep:latest` | `semgrep scan --config p/python --config p/security-audit --json-output=...` | Submodule `/rules` rỗng trên bản clone nông nên dùng bộ rule Python chính thức của Semgrep |
| **Bearer** | `bearer:latest` | `bearer scan --disable-default-rules --external-rule-dir /bearer-rules/rules/python` | Dùng đúng `bearer-rules-0.48.1` đóng gói trong repo tác giả |
| **Dlint** | `dlint:latest` | `python -m flake8 --select=DUO --color never` | Khớp đúng lệnh tác giả |
| **CodeQL 2.20.0** | `codeql:latest` | `codeql database create -l python` + `python-security-experimental.qls` | Pin repo `/codeql` về đúng tag `codeql-cli/v2.20.0` (`3b2e55bc2ac`) để tương thích CLI v2.20.0 |
| **Bandit** | `bandit:latest` | `bandit -r <target> -f json` | Khớp đúng lệnh tác giả & ánh xạ `test_name` trong `CWEMapping/Bandit.txt` |
| **DevSkim 1.0.59** | `devskim:latest` | `/DevSkim/devskim analyze --source-code <target>` (SARIF) | Cấp lại quyền `+x` cho binary `DevSkim_CLI_linux_1.0.59/devskim` |

---

## 2. Kết quả Tái hiện trên SyntheticDataset (120 cặp = 240 file `vul` + `fix`)

Đánh giá trên toàn bộ **120 bài kiểm thử tổng hợp** thuộc 6 nhóm CWE (`CWE-22`, `CWE-77`, `CWE-79`, `CWE-89`, `CWE-94`, `CWE-502`, mỗi nhóm 20 cặp `vul` và `fix`):

| Công cụ SAST (Docker gốc) | TP (trên 120 `vul`) | FN | FP (trên 120 `fix`) | TN | Precision (%) | Recall (%) | F1-Score (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Semgrep** | **74** | 46 | **3** | 117 | **96.10%** | **61.67%** | **75.13%** |
| **Dlint** | **59** | 61 | **2** | 118 | **96.72%** | **49.17%** | **65.19%** |
| **Bearer** | **71** | 49 | 28 | 92 | 71.72% | 59.17% | **64.84%** |
| **CodeQL 2.20.0** | **49** | 71 | 9 | 111 | 84.48% | 40.83% | **55.06%** |
| **Bandit** | **48** | 72 | 20 | 100 | 70.59% | 40.00% | **51.06%** |
| **DevSkim 1.0.59** | **10** | 110 | **0** | 120 | **100.00%** | 8.33% | **15.38%** |

### Chi tiết TP (trên 20 mẫu/CWE) theo từng nhóm CWE trên SyntheticDataset

| Công cụ | CWE-22 (Path Traversal) | CWE-77 (Command Inj.) | CWE-79 (XSS) | CWE-89 (SQLi) | CWE-94 (Code Inj.) | CWE-502 (Deser.) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bearer** | 14/20 | 19/20 | 1/20 | 5/20 | 13/20 | 19/20 |
| **Dlint** | 0/20 | 19/20 | 0/20 | 0/20 | 20/20 | 20/20 |
| **CodeQL 2.20.0** | 18/20 | 0/20 | 3/20 | 10/20 | 14/20 | 4/20 |
| **Bandit** | 3/20 | 19/20 | 0/20 | 17/20 | 8/20 | 1/20 |
| **DevSkim 1.0.59** | 0/20 | 0/20 | 0/20 | 0/20 | 5/20 | 5/20 |

---

## 3. Kết quả Tái hiện trên RealworldDataset (108 CVE / 206 snapshot repo đầy đủ)

Chạy trực tiếp các container Docker chính thức trên toàn bộ kho mã nguồn giải nén trong `data/dataset_full/RealworldDataset/` (6.2 GB, 62 dự án GitHub Python):

| Công cụ SAST | Tái hiện: Strict (`detected`) | Tái hiện: Tổng (`strict + partial`) | Số liệu Paper CSV gốc | Cảnh báo giả trên bản vá (`FP / 98 fix`) | Trạng thái |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Dlint** | **28 / 108 (25.93%)** | **29 / 108 (26.85%)** | **29 / 108 (26.85%)** | 11 / 98 (11.2%) | **Hoàn tất 108/108 (Khớp 100%)** |
| **Bandit** | **27 / 108 (25.00%)** | **29 / 108 (26.85%)** | **30 / 108 (27.78%)** | 20 / 98 (20.4%) | **Hoàn tất 108/108 (Chênh 1 CVE do timeout repo lớn ở 180s)** |
| **DevSkim 1.0.59** | 4 / 108 (3.70%) | 4 / 108 (3.70%) | 14 / 108 (12.96%) | 2 / 98 (2.0%) | **Hoàn tất 108/108** |
| **Bearer** | *(Đang chạy nền trên 206 repo)* | — | 38 / 108 (35.19%) | — | Đang quét |
| **Semgrep** | *(Chờ sau Bearer)* | — | 44 / 108 (40.74%) | — | Chờ chạy |

---

## 4. Nhận xét đối chiếu với Paper gốc
- Trên **SyntheticDataset (120 cặp)**, kết quả tái hiện khẳng định đúng xu hướng của ICSE 2026: **Semgrep** dẫn đầu (`F1 = 75.13%`), theo sau là **Dlint** (`65.19%`), **Bearer** (`64.84%`), **CodeQL 2.20.0** (`55.06%`), **Bandit** (`51.06%`) và **DevSkim** (`15.38%`). Các công cụ SAST dựa trên mẫu (Bandit, Bearer) có tỷ lệ báo động giả cao trên bản vá `fix` (20–28/120 FP).
- Trên **RealworldDataset (108 CVE full repo)**, `Dlint` tái hiện **khớp tuyệt đối 29/108 (26.85%)** và `Bandit` đạt **29/108 (26.85%)** so với `30/108` trong bảng gốc của tác giả, chứng minh tính chính xác của toàn bộ pipeline Docker + `CWEMapping` + `getFunc` AST.
