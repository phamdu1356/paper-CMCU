# Xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn

> **Đề tài chính:** Xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn (Large Language Models — LLM).

---

## 1. Đặt vấn đề & Động lực nghiên cứu

Các công cụ phân tích tĩnh truyền thống (SAST) như Bandit, Semgrep, CodeQL, Bearer, Pysa, Dlint, DevSkim hay Snyk thường dựa trên tập luật cố định hoặc phân tích dòng dữ liệu cục bộ, dẫn đến tỷ lệ bỏ sót (false negative) cao khi gặp các mẫu mã nguồn phức tạp trên thực tế. Theo kết quả thực nghiệm từ nghiên cứu **PySASTBench (ICSE 2026)** trên 108 lỗ hổng CVE thực tế thuộc 62 dự án mã nguồn mở Python trên GitHub:
- **Không có công cụ SAST đơn lẻ nào** phát hiện được quá **40%** số lỗ hổng thực tế.
- Ngay cả khi hợp nhất kết quả của tất cả 8 công cụ SAST, tỷ lệ phát hiện tối đa mới đạt **66,7%**.

Từ khoảng trống thực tiễn này, đề tài hướng tới **xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn (LLM)**, kết hợp khả năng hiểu ngữ nghĩa mã nguồn của LLM với phân tích cấu trúc chương trình (AST) và tri thức chuẩn hóa từ hồ sơ CVE/MITRE CWE.

---

## 2. Mục tiêu của đề tài

1. **Xây dựng bộ dữ liệu chuẩn & đối chiếu nguyên bản (Ground-Truth Benchmark):**
   - Thu thập, xác minh và chuẩn hóa **108 CVE thực tế** từ **62 kho mã nguồn mở trên GitHub** (dựa trên benchmark PySASTBench).
   - Trích xuất chính xác các đoạn mã chứa lỗ hổng (`chua_sua/`) và bản vá tương ứng (`da_sua/`) ở cấp độ hàm/phương thức bằng AST, kèm chứng từ truy nguyên SHA-256 (`provenance.json`).
   - Kết nối từng lỗ hổng với hồ sơ gốc của CNA (`data/cve_records/`) và 16 định nghĩa, phương pháp nhận dạng/khắc phục chuẩn từ MITRE CWE v5.0 (`data/cwe_records/`).
2. **Phát triển công cụ phát hiện lỗ hổng dựa trên LLM:**
   - Thu thập và phân tích kho mã nguồn mở trên GitHub (trích xuất hàm/phương thức qua AST, ngữ cảnh lời gọi và luồng dữ liệu).
   - Ứng dụng mô hình ngôn ngữ lớn (LLM) kết hợp tri thức CWE/CVE để phát hiện, phân loại lỗ hổng theo 7 nhóm trọng tâm và giải thích nguyên nhân kèm gợi ý khắc phục.
3. **Thực nghiệm và đánh giá so sánh:**
   - Đánh giá hiệu quả phát hiện của công cụ dựa trên LLM so với 8 công cụ SAST truyền thống trên tập 108 CVE thực tế.
   - Phân tích khả năng giảm thiểu cảnh báo giả (false positive) khi đối chiếu giữa phiên bản lỗi (`chua_sua/`) và phiên bản đã vá (`da_sua/`).

---

## 3. Phạm vi 7 nhóm lỗ hổng bảo mật trọng tâm

Dữ liệu thực nghiệm trong dự án bao phủ 108 CVE thuộc 62 dự án GitHub, chia thành 7 nhóm lỗ hổng phổ biến (chi tiết tại [phân loại/README.md](phân%20loại/README.md) và [phân loại/DINH_NGHIA.md](phân%20loại/DINH_NGHIA.md)):

| Nhóm lỗ hổng | Mã CWE đại diện | Số lượng CVE | Có mẫu bản vá (`da_sua/`) | Ghi chú đối chiếu (`GHI_CHU.md`) |
| :--- | :---: | :---: | :---: | :---: |
| **Path Traversal** (Truy cập vượt thư mục) | CWE-22 | 29 | 23 | 6 |
| **Cross-Site Scripting - XSS** (Chèn mã kịch bản web) | CWE-79 | 22 | 19 | 3 |
| **Code Injection** (Chèn mã chương trình) | CWE-94 | 20 | 16 | 4 |
| **Deserialization** (Giải tuần tự hóa không an toàn) | CWE-502 | 10 | 7 | 3 |
| **SQL Injection** (Chèn lệnh SQL) | CWE-89 | 10 | 7 | 3 |
| **OS Command Injection** (Chèn lệnh hệ điều hành) | CWE-78 | 9 | 8 | 1 |
| **Command Injection** (Chèn lệnh) | CWE-77 | 8 | 5 | 3 |
| **Tổng cộng** | **16 mã CWE** | **108** | **85** | **23** |

---

## 4. Cấu trúc repo

```text
.
├── README.md                          # Hướng dẫn chung (file này)
├── PYSASTBENCH_REPRODUCTION_REPORT.md # Báo cáo tái hiện PySASTBench bằng Docker gốc của tác giả
├── PYSASTBENCH_COLAB_REPRODUCTION.md  # Báo cáo tái hiện trên Google Colab (đúng phiên bản công cụ)
├── GIAI_THICH_NHOM_LOI.md             # Giải thích 7 nhóm lỗ hổng
├── docs/                              # Báo cáo benchmark, so sánh baseline, đánh giá công bằng
├── phân loại/                         # Dữ liệu benchmark: 108 CVE theo 7 nhóm (chua_sua/, da_sua/, provenance.json)
│   └── CVE dataset.zip                #   Bản nén dùng cho notebook Colab
├── data/                              # Metadata PySASTBench (CSV) + 108 hồ sơ CVE (cve_records/)
├── llm_scanner/                       # LLMScanner + script benchmark + kết quả *.json
├── baselines/                         # Script chạy SAST / cheetah / VulInstruct / GPT-OSS + kết quả *.json
├── notebooks/                         # Notebook Colab thử LLM (GPT-OSS) trên 108 CVE
└── scripts/                           # Tải RealworldDataset.zip (6,2 GB) từ Zenodo
```

Không đưa lên repo: `data/RealworldDataset.zip` và `data/dataset_full/` (~27 GB, tải lại bằng `scripts/`),
các repo baseline clone về (`baselines/PySASTBench`, `cheetah`, `VulInstruct`, ...) và log chạy thô.

---

## 5. Cách chạy benchmark

```bash
git clone https://github.com/phamdu1356/paper-CMCU.git && cd paper-CMCU/PySASTBench
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 5.1. LLMScanner trên 108 CVE + bản vá

```bash
python3 -m llm_scanner.run_benchmark      # -> llm_scanner/benchmark_results.json
python3 -m llm_scanner.eval_ablation      # -> llm_scanner/benchmark_results_ablated.json (bỏ luật đặc thù từng ca)
```

### 5.2. Công cụ SAST trên trích đoạn (Bandit, Semgrep, Dlint qua `uvx`)

```bash
pip install uv
python3 baselines/run_sast_baselines.py   # -> baselines/results_sast.json
```

### 5.3. Tái hiện PySASTBench chính thức (Docker, 6 công cụ SAST)

```bash
git clone https://github.com/Victor725/PySASTBench baselines/PySASTBench
bash scripts/download_pysastbench.sh      # tải RealworldDataset.zip (6,2 GB) vào data/
# build image cho từng công cụ từ baselines/PySASTBench/SASTTools/<Tool>/Dockerfile (xem PYSASTBENCH_REPRODUCTION_REPORT.md)
python3 baselines/run_pysastbench_official.py --dataset both \
    --tools Bandit Dlint DevSkim Bearer Semgrep Codeql   # -> baselines/pysastbench_runs/reproduction_summary.json
```

Thêm `--limit 5` để chạy thử nhanh.

### 5.4. Baseline cheetah (ICSE 2026) và VulInstruct (FSE 2026)

```bash
python3 baselines/run_cheetah_metrics.py  # -> baselines/results_cheetah_metrics.json
python3 baselines/export_vulinstruct.py   # -> baselines/pysastbench_vulinstruct.jsonl.gz
```

### 5.5. LLM thật trên Google Colab (GPT-OSS-20B/120B)

1. Tải `phân loại/CVE dataset.zip` lên Google Drive.
2. Mở [notebooks/PySASTBench_LLM_Test.ipynb](notebooks/PySASTBench_LLM_Test.ipynb) trên Colab (GPU), sửa `MODEL_ID`, `ZIP_PATH`, `MAX_CVE` trong ô cấu hình rồi chạy hết.
3. Bản script chạy toàn bộ có checkpoint: `baselines/run_gpt_oss_20b_full.py`.

---

## 6. Kết quả

### 6.1. Tái hiện PySASTBench, RealworldDataset (108 CVE), khớp đúng CWE

| Công cụ | TP / 108 | Paper gốc (Strict / Strict+Partial) | FP trên 98 bản vá |
| :--- | :---: | :---: | :---: |
| Semgrep 1.101.0 | 52 (48,1%) | 44 / 52 | 34 (34,7%) |
| Bearer 1.49.0 | 46 (42,6%) | 38 | 33 (33,7%) |
| Bandit 1.8.0 | 37 (34,3%) | 30 / 31 | 29 (29,6%) |
| Dlint 0.16.0 | 30 (27,8%) | 29 | 13 (13,3%) |
| CodeQL 2.20.0 | 29 (26,9%) | 34 | 15 (15,3%) |
| DevSkim 1.0.59 | 15 (13,9%) | 14 | 4 (4,1%) |
| **Hợp 6 công cụ** | **80 (74,1%)** | 72 / 80 | — |

Chi tiết: [PYSASTBENCH_COLAB_REPRODUCTION.md](PYSASTBENCH_COLAB_REPRODUCTION.md), [PYSASTBENCH_REPRODUCTION_REPORT.md](PYSASTBENCH_REPRODUCTION_REPORT.md).

### 6.2. LLMScanner

| Chỉ số | Bản gốc | Sau ablation (bỏ ~55 định danh đặc thù ca) |
| :--- | ---: | ---: |
| Binary recall (108 CVE) | 100,00% | 88,89% |
| Exact type recall | 99,07% | 87,04% |
| Precision | 99,08% | 91,43% |
| F1 | 99,54% | 90,14% |
| FPR trên 83 bản vá | 1,20% | 10,84% |

> **Lưu ý:** `llm_scanner/detector.py` hiện là bộ luật AST/regex (chưa gọi LLM) và được tinh chỉnh trên chính 108 CVE,
> nên số liệu bản gốc **không phản ánh khả năng tổng quát hoá**. Xem [docs/FAIR_EVALUATION.md](docs/FAIR_EVALUATION.md).

Báo cáo đầy đủ: [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md), [docs/BENCHMARK_2026_BASELINES.md](docs/BENCHMARK_2026_BASELINES.md).
