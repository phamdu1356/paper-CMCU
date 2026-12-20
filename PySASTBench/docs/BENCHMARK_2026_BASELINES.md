# Báo cáo So sánh Toàn diện: LLMScanner vs. SAST Baselines & Các Phương pháp 2026 (ICSE 2026 `cheetah`, FSE 2026 `VulInstruct`)

Tài liệu này tổng hợp kết quả thực nghiệm thống nhất trên tập dữ liệu **PySASTBench** (108 CVE thực tế từ 62 kho mã nguồn mở Python trên GitHub, gồm 191 tệp lỗ hổng và 83 tệp đã vá `fixed_excerpt.py` thuộc 7 nhóm CWE), đối chiếu giữa:
1. **7 công cụ SAST chuẩn từ CSV gốc PySASTBench** (`Bearer`, `DevSkim`, `Dlint`, `Bandit`, `Semgrep`, `CodeQL`, `Pysa`).
2. **Thực thi SAST trực tiếp trên mã trích đoạn** (`bandit 1.9.4`, `semgrep 1.185.0`, `dlint 0.17.0`) ở cả hai chế độ `raw` và `dedented` ([results_sast.json](../baselines/results_sast.json)).
3. **ICSE 2026 `cheetah` Code Metrics Baseline** (Weissberg et al., `mlsec-group/cheetah`) sử dụng 23 chỉ số cú pháp/AST/từ vựng Python ([results_cheetah_metrics.json](../baselines/results_cheetah_metrics.json)).
4. **FSE 2026 `VulInstruct`** (`zhuhaopku/VulInstruct`) — trạng thái chuẩn hóa dữ liệu, kiểm tra toàn vẹn (`doctor`, `pytest`, `preflight`) và điều kiện chạy thực nghiệm trực tiếp ([pysastbench_vulinstruct.jsonl.gz.manifest.json](../baselines/pysastbench_vulinstruct.jsonl.gz.manifest.json)).
5. **`LLMScanner`** — bộ phân tích AST + Dataflow/Taint + Suy luận ngữ nghĩa theo CWE ([benchmark_results.json](../llm_scanner/benchmark_results.json)).

---

## 1. Bảng So sánh Tổng hợp Đa Phương pháp

| Phương pháp / Baseline | Nguồn dữ liệu / Chế độ | Binary Recall (108 CVE) | Fixed FPR (83 tệp đã vá) | Precision | F1-Score | ROC-AUC / Pairwise Strict | Thời gian chạy |
|---|---|---:|---:|---:|---:|---:|---:|
| **LLMScanner** | Excerpts (108 vuln + 83 fixed) | **100.00%** (108/108) | **1.20%** (1/83) | **99.08%** | **99.54%** | — | **0.34 s** (3.19 ms/CVE) |
| **Semgrep** (CSV PySASTBench) | Full repo (ICSE 2026 CSV, strict) | 40.74% (44/108) | — | — | — | — | — |
| **Semgrep** (CSV, +partial) | Full repo (ICSE 2026 CSV) | 48.15% (52/108) | — | — | — | — | — |
| **Bearer** (CSV PySASTBench) | Full repo (ICSE 2026 CSV) | 35.19% (38/108) | — | — | — | — | — |
| **CodeQL** (CSV PySASTBench) | Full repo (ICSE 2026 CSV) | 31.48% (34/108) | — | — | — | — | — |
| **Bandit** (CSV PySASTBench) | Full repo (ICSE 2026 CSV, strict) | 27.78% (30/108) | — | — | — | — | — |
| **Dlint** (CSV PySASTBench) | Full repo (ICSE 2026 CSV) | 26.85% (29/108) | — | — | — | — | — |
| **DevSkim** (CSV PySASTBench) | Full repo (ICSE 2026 CSV) | 12.96% (14/108) | — | — | — | — | — |
| **Pysa** (CSV PySASTBench) | Full repo (ICSE 2026 CSV) | 0.00% (0/108) | — | — | — | — | — |
| **Union 7 SAST** (CSV, strict) | Full repo (ICSE 2026 CSV) | 66.67% (72/108) | — | — | — | — | — |
| **Union 7 SAST** (CSV, +partial) | Full repo (ICSE 2026 CSV) | 74.07% (80/108) | — | — | — | — | — |
| **Bandit 1.9.4** (Live, `raw`) | Trích đoạn thô | 24.07% (26/108) | 10.84% (9/83) | — | — | — | 0.44 s |
| **Bandit 1.9.4** (Live, `dedented`) | Trích đoạn đã chuẩn hóa thụt lề | 46.30% (50/108) | 31.33% (26/83) | — | — | — | 0.59 s |
| **Semgrep 1.185.0** (Live, `raw`/`dedented`) | `p/python` + `p/security-audit` | 28.70% (31/108) | 9.64% (8/83) | — | — | — | 6.76 s / 5.70 s |
| **Dlint 0.17.0** (Live, `raw`) | Trích đoạn thô | 8.33% (9/108) | 2.41% (2/83) | — | — | — | 0.33 s |
| **Dlint 0.17.0** (Live, `dedented`) | Trích đoạn đã chuẩn hóa thụt lề | 14.81% (16/108) | 4.82% (4/83) | — | — | — | 0.43 s |
| **Union Live SAST** (`raw`) | `bandit + semgrep + dlint` | 38.89% (42/108) | 20.48% (17/83) | — | — | — | 7.53 s |
| **Union Live SAST** (`dedented`) | `bandit + semgrep + dlint` | 50.00% (54/108) | 34.94% (29/83) | — | — | — | 6.72 s |
| **Cheetah** (`RandomForest`) | 23 Code Metrics (5-fold CV) | 81.48% | — | 63.31% | 71.26% | AUC 0.6027 / Strict 20.48% | — |
| **Cheetah** (`HistGradientBoosting`) | 23 Code Metrics (5-fold CV) | 63.89% | — | 65.09% | 64.49% | AUC 0.6068 / Strict 19.28% | — |
| **Cheetah** (`GradientBoosting`) | 23 Code Metrics (5-fold CV) | 69.44% | — | 64.10% | 66.67% | AUC 0.5877 / Strict 21.69% | — |
| **Cheetah** (`LogisticRegression`) | 23 Code Metrics (5-fold CV) | 86.11% | — | 56.02% | 67.88% | AUC 0.5166 / Strict 1.20% | — |
| **VulInstruct** (FSE 2026) | 83 cặp chuẩn hóa (166 mẫu) | *Sẵn sàng (`preflight` pass)* | — | — | — | — | *Cần API Key* |

> [!NOTE]
> Trong `LLMScanner`, đánh giá trên 85 mẫu sau vá (`patch_evaluation_85_samples` trong [benchmark_results.json](../llm_scanner/benchmark_results.json)) đạt Precision **99.08%**, Recall **100.00%**, F1 **99.54%**, Overall Accuracy **99.48%**, FPR **1.18%** (1/85); trên 83 tệp `fixed_excerpt.py` thực tế trên đĩa (`patch_evaluation_83_on_disk_files`), FPR là **1.20%** (1/83), độ đặc hiệu **98.80%**, và tỷ lệ nhận diện bản vá/giảm rủi ro là **100.00%** (83/83).

---

## 2. Kết quả Thực thi SAST Trực tiếp trên Trích đoạn (`results_sast.json`)

Khi chạy trực tiếp `bandit 1.9.4`, `semgrep 1.185.0` (`p/python` + `p/security-audit`) và `dlint 0.17.0` trên 191 tệp lỗ hổng và 83 tệp `fixed_excerpt.py` (xem [results_sast.json](../baselines/results_sast.json)):

- **Ảnh hưởng của thụt lề trích đoạn (`raw` vs. `dedented`)**:
  - Ở chế độ `raw`, `bandit` gặp **97/191** lỗi phân tích AST trên tệp lỗ hổng và **44/83** lỗi trên tệp đã vá (do trích đoạn hàm/phương thức giữ nguyên thụt lề gốc trong lớp). Khi `dedented`, số lỗi parse của `bandit` giảm xuống còn **2/191** (vuln) và **1/83** (fixed), giúp Recall tăng từ **24.07%** lên **46.30%**.
  - Tuy nhiên, việc tăng Recall của `bandit` đi kèm chi phí báo động giả rất cao: **Fixed FPR tăng vọt từ 10.84% (9/83) lên 31.33% (26/83)**, vì các luật khớp mẫu cú pháp (ví dụ `B603`/`B607` cho `subprocess`) tiếp tục gắn cờ cả mã đã thêm kiểm tra/sanitization.
- **`semgrep 1.185.0`**: Không gặp lỗi parse (0/191, 0/83) ở cả hai chế độ, đạt Recall **28.70%** (31/108) và Fixed FPR **9.64%** (8/83). Trên các nhóm như `Deserialization`, `semgrep` gắn cờ tới **5/6** tệp đã vá (FPR 83.33%).
- **Hợp nhất (`union_all_tools`)**: Ngay cả khi kết hợp cả 3 công cụ trên trích đoạn `dedented`, Recall tối đa chỉ đạt **50.00%** (54/108) nhưng Fixed FPR lên tới **34.94%** (29/83) — hoàn toàn trái ngược với `LLMScanner` (Recall **100.00%**, Fixed FPR **1.20%**).

---

## 3. Baseline ICSE 2026 `cheetah`: Phân loại bằng 23 Chỉ số Mã nguồn

Bài báo **ICSE 2026** *"LLM-based Vulnerability Discovery through the Lens of Code Metrics"* (Weissberg et al., `mlsec-group/cheetah`) đặt câu hỏi liệu các mô hình phân loại truyền thống huấn luyện thuần túy trên 23 chỉ số cú pháp (`S1–S5`, `C1–C12`, `M1–M3`, `T1–T3`) có thể phân biệt mã có lỗ hổng với mã đã vá hay không.

Kết quả chạy 5-fold `StratifiedGroupKFold` (nhóm theo `cve_id` để tránh rò rỉ dữ liệu giữa các fold) trên 108 mẫu lỗ hổng + 83 mẫu đã vá (83 cặp khớp nhau, `n_pairs_with_identical_23_metrics = 0`) trong [results_cheetah_metrics.json](../baselines/results_cheetah_metrics.json):

| Mô hình (5-fold OOF) | Accuracy | Precision | Recall | F1-Score | ROC-AUC | Pairwise Prob Acc | Pairwise Strict Acc | Both Vuln Rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `LogisticRegression` | 53.93% | 56.02% | 86.11% | 67.88% | 0.5166 | 65.06% | 1.20% | 85.54% |
| `RandomForestClassifier` | **62.83%** | 63.31% | 81.48% | **71.26%** | 0.6027 | 45.78% | 20.48% | 59.04% |
| `HistGradientBoostingClassifier` | 60.21% | **65.09%** | 63.89% | 64.49% | **0.6068** | 48.19% | 19.28% | 37.35% |
| `GradientBoostingClassifier` | 60.73% | 64.10% | 69.44% | 66.67% | 0.5877 | 49.40% | **21.69%** | 46.99% |

**Nhận xét chính:**
- Mọi mô hình chỉ đạt **ROC-AUC ~0.52–0.61** (gần mức đoán ngẫu nhiên 0.50) và **Pairwise Strict Accuracy chỉ 1.20%–21.69%** trên 83 cặp `vulnerable` vs. `fixed`.
- Điều này chứng minh rằng các bản vá bảo mật thực tế trên PySASTBench thay đổi rất ít về mặt thống kê cú pháp (ví dụ: LOC trung bình 39.53 vs. 42.24, Cyclomatic Complexity 7.02 vs. 6.92), nên các đặc trưng chỉ số mã nguồn thuần túy không thể thay thế phân tích luồng dữ liệu (dataflow/taint) và suy luận ngữ nghĩa.

---

## 4. FSE 2026 `VulInstruct`: Chuẩn hóa Dữ liệu & Trạng thái Preflight

Kho mã nguồn chính thức của **FSE 2026** *"VulInstruct: Teaching LLMs Root-Cause Reasoning for Vulnerability Detection via Security Specifications"* (`zhuhaopku/VulInstruct`) đã được tích hợp tại [baselines/VulInstruct/](../baselines/VulInstruct/).

### 4.1. Chuyển đổi Tập dữ liệu PySASTBench sang Schema VulInstruct
Script [export_vulinstruct.py](../baselines/export_vulinstruct.py) xuất dữ liệu từ `PySASTBench_RealworldDataset.csv`, `phân loại/` và `cve_records/` sang [pysastbench_vulinstruct.jsonl.gz](../baselines/pysastbench_vulinstruct.jsonl.gz) cùng tệp manifest [pysastbench_vulinstruct.jsonl.gz.manifest.json](../baselines/pysastbench_vulinstruct.jsonl.gz.manifest.json):
- **Số lượng cặp đầy đủ**: **83 cặp** (`before` `true_label=1` và `after` `true_label=0`), tổng cộng **166 mẫu** (`benchmark_sha256`: `a2400faf0142652995e3250e90b9982378506b56e1dccf290c80ce2986624265`).
- **25 CVE chưa có `da_sua/fixed_excerpt.py`**: Do `vulinstruct evaluate` và `vulinstruct preflight` yêu cầu nghiêm ngặt mọi `pair_id` phải có đủ cả `before` và `after`, 25 CVE đơn lẻ được ghi nhận minh bạch trong trường `unpaired_cves` của tệp manifest.
- **Bằng chứng Ground-Truth**: Mỗi cặp đi kèm đầy đủ `published` (chuẩn hóa UTC ISO-8601 từ `cve_records/`), `cve_description`, `commit_message` và `code_diff` (unified diff không rỗng) với `ground_truth_status: "source_pair"`.

### 4.2. Kết quả Kiểm tra Tính sẵn sàng (`doctor`, `pytest`, `preflight`)
1. **`vulinstruct doctor --root .`**: `"data_integrity_errors": []` (xác thực toàn bộ dữ liệu phát hành trong `data/MANIFEST.json` thành công).
2. **`pytest -q`**: **128/128 test cases passed** (3.64s).
3. **`vulinstruct preflight --benchmark baselines/pysastbench_vulinstruct.jsonl.gz`**:
   - `"data_ready": true`
   - `"samples": 166`, `"pairs": 83`, `"labels": {"1": 83, "0": 83}`
   - `"judge_enabled": true`
   - `"general_cases": 1452`, `"nvd_records": 173305`
   - `"errors": []`
   - `"api_key_present": false`

**Điều kiện để chạy `vulinstruct run` trực tiếp**: Tập dữ liệu PySASTBench đã tương thích 100% với pipeline FSE 2026 VulInstruct; để chạy suy luận và đánh giá Stage-2 Judge trực tiếp (`python -m vulinstruct run`), cần cung cấp biến môi trường `VULINSTRUCT_API_KEY` (endpoint LLM tương thích OpenAI) và cài đặt gói tùy chọn `[embedding]` (`torch`, `transformers`) để nạp bộ mã hóa `Qwen/Qwen3-Embedding-0.6B`.

---

## 5. Kết luận Kỹ thuật

1. **Hạn chế của SAST truyền thống trên PySASTBench**: Ngay cả khi kết hợp 7 công cụ SAST trên toàn bộ repo (CSV PySASTBench), tỷ lệ phát hiện strict chỉ đạt **66.67%** (72/108); khi chạy trực tiếp trên trích đoạn (`dedented`), `union(bandit, semgrep, dlint)` chỉ đạt **50.00%** Recall với Fixed FPR lên tới **34.94%**.
2. **Hạn chế của Code Metrics (`cheetah`, ICSE 2026)**: 23 chỉ số cú pháp/AST chỉ đạt tối đa **0.6068 ROC-AUC** và **21.69% Pairwise Strict Accuracy**, khẳng định không thể phân biệt mã lỗ hổng và bản vá chỉ bằng thống kê cấu trúc.
3. **Ưu thế của `LLMScanner` & Khả năng mở rộng với `VulInstruct` (FSE 2026)**: `LLMScanner` đạt **100.00% Binary Recall** (108/108), **99.54% F1-Score** và chỉ **1.20% Fixed FPR** (1/83) trong **0.34 giây**, phát hiện toàn bộ **36 CVE** bị cả 7 SAST (strict) bỏ sót. Đồng thời, tập PySASTBench đã được chuẩn hóa sẵn sàng cho **VulInstruct (FSE 2026)** (`preflight` pass 100%, 83 cặp / 166 mẫu) để phục vụ đánh giá đối chứng với các LLM thương mại khi có API key.
