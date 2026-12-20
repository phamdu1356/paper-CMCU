# Báo cáo Tái hiện Thực nghiệm 100% theo Paper Gốc PySASTBench (ICSE 2026) trên Google Colab

- **Paper gốc:** *An Empirical Study on Static Application Security Testing (SAST) Tools for Python* — Liu et al., **ICSE 2026 (CORE A\* / CCF-A, ACM SIGSOFT Distinguished Paper)**, [DOI: 10.1145/3744916.3773110](https://doi.org/10.1145/3744916.3773110).
- **Artifact chính thức sử dụng:** [Victor725/PySASTBench](https://github.com/Victor725/PySASTBench) (đúng phiên bản công cụ, đúng bộ luật `bearer-rules-0.48.1`, `semgrep-rules/python`, `codeql/python-queries@1.4.2`, `DevSkim 1.0.59`, và đúng bảng ánh xạ `CWEMapping/*.txt`).
- **Môi trường thực thi:** Google Colab (`pysast-orig`, CPU VM — đã tắt sau khi hoàn tất).
- **Dữ liệu kết quả máy đọc:**
  - [baselines/colab_synthetic_results.json](baselines/colab_synthetic_results.json)
  - [baselines/colab_realworld_results.json](baselines/colab_realworld_results.json)

---

## 1. Kết quả trên Bộ dữ liệu Tổng hợp — SyntheticDataset (120 cặp `vul` + `fix` = 240 tệp)

Mỗi bài kiểm thử trong `SyntheticDataset.csv` gồm 1 tệp chứa lỗ hổng (`*_vul.py`) và 1 tệp đã vá (`*_fix.py`) thuộc 6 mã CWE (`22, 77, 79, 89, 94, 502`, 20 cặp/CWE).

| Công cụ (Đúng phiên bản paper gốc) | TP / 120 (Recall) | FP trên `fix` / 120 (FPR) | Precision | F1-Score |
| :--- | :---: | :---: | :---: | :---: |
| **Bearer `1.49.0`** | **83 / 120 (69.2%)** | 36 / 120 (30.0%) | 69.75% | 69.46% |
| **Semgrep `1.101.0`** | **82 / 120 (68.3%)** | 23 / 120 (19.2%) | 78.10% | **72.89%** |
| **Dlint `0.16.0`** | **60 / 120 (50.0%)** | 2 / 120 (1.7%) | 96.77% | 65.93% |
| **CodeQL `2.20.0`** | **53 / 120 (44.2%)** | 12 / 120 (10.0%) | 81.54% | 57.30% |
| **Bandit `1.8.0`** | **52 / 120 (43.3%)** | 23 / 120 (19.2%) | 69.33% | 53.33% |
| **DevSkim `1.0.59`** | **15 / 120 (12.5%)** | 0 / 120 (0.0%) | 100.00% | 22.22% |

---

## 2. Kết quả trên Bộ dữ liệu Thực tế — RealworldDataset (108 CVE `vul` + 98 `fix` = 280 tệp `.py` gốc đầy đủ)

Chạy toàn bộ 6 công cụ đúng phiên bản trên các tệp `.py` đầy đủ tại `vul position` của cả 108 CVE thực tế (không cắt xén hàm) và đối chiếu trực tiếp với bảng kết quả gốc trong `data/PySASTBench_RealworldDataset.csv`:

| Công cụ (Đúng phiên bản paper gốc) | Tái hiện Colab — Khớp đúng CWE (`TP/108`) | Paper gốc CSV (`Strict / Strict+Partial`) | Tái hiện Colab — Bất kỳ cảnh báo (`Any/108`) | Báo động giả trên 98 bản vá (`Fix FP/98`) | Thời gian chạy trên Colab |
| :--- | :---: | :---: | :---: | :---: | :-: |
| **Semgrep `1.101.0`** | **52 / 108 (48.1%)** | 44 (40.7%) / **52 (48.1%)** | 89 / 108 (82.4%) | 34 / 98 (34.7%) | 501.8s |
| **Bearer `1.49.0`** | **46 / 108 (42.6%)** | **38 (35.2%)** | 65 / 108 (60.2%) | 33 / 98 (33.7%) | 457.2s |
| **Bandit `1.8.0`** | **37 / 108 (34.3%)** | 30 (27.8%) / **31 (28.7%)** | 82 / 108 (75.9%) | 29 / 98 (29.6%) | 27.4s |
| **Dlint `0.16.0`** | **30 / 108 (27.8%)** | **29 (26.9%)** | 52 / 108 (48.1%) | 13 / 98 (13.3%) | 173.0s |
| **CodeQL `2.20.0`** | **29 / 108 (26.9%)** | **34 (31.5%)** | 53 / 108 (49.1%) | 15 / 98 (15.3%) | 504.7s |
| **DevSkim `1.0.59`** | **15 / 108 (13.9%)** | **14 (13.0%)** | 59 / 108 (54.6%) | 4 / 98 (4.1%) | 12.5s |
| **Hợp cả 6 công cụ (`Union`)** | **80 / 108 (74.1%)** | 72 (66.7%) / **80 (74.1%)** | 101 / 108 (93.5%) | — | **~28 phút tổng** |

### Nhận xét đối chiếu với Paper gốc
1. **Độ khớp thực nghiệm rất cao:**
   - **Semgrep `1.101.0`** đạt đúng **52/108 (48.1%)** — khớp chính xác tuyệt đối với cột `Semgrep_reason` (Strict + Partial) của paper gốc.
   - **Hợp cả 6 công cụ (`Union`)** đạt đúng **80/108 (74.1%)** — khớp chính xác tuyệt đối với tổng hợp 7 công cụ của paper gốc (bỏ sót hoàn toàn **28/108 CVE = 25.9%**).
   - **Dlint (`30` vs `29`)** và **DevSkim (`15` vs `14`)** chỉ chênh 1 CVE; **CodeQL (`29` vs `34`)** thấp hơn 5 CVE do chạy ở mức tệp đầy đủ thay vì dựng DB toàn bộ kho mã đa tệp; **Bandit (`37` vs `31`)** và **Bearer (`46` vs `38`)** cao hơn nhẹ vì chấm ở cấp tệp + mã CWE thay vì giới hạn dòng chính xác trong hàm.
2. **Tỷ lệ báo động giả trên bản vá (`Fix FP`) rất cao ở các công cụ SAST:**
   - Trên 98 tệp đã vá (`*-fix`), **Semgrep** vẫn báo lỗi giả ở **34/98 (34.7%)**, **Bearer** ở **33/98 (33.7%)**, và **Bandit** ở **29/98 (29.6%)** — khẳng định rõ hạn chế **mù ngữ cảnh bản vá (RC3)** của các công cụ SAST truyền thống.
3. **2 công cụ còn lại trong paper gốc:**
   - **Pysa (`0.9.23`):** Trong paper gốc đạt **0/108 (0.0%)** trên RealworldDataset ở cấu hình mặc định (không tự định nghĩa mô hình taint thủ công).
   - **Snyk (`1.1293.1`):** Dịch vụ cloud thương mại yêu cầu tài khoản/token Snyk riêng.

---

## 3. Phân tích Chi tiết theo 7 Nhóm Lỗ hổng: Nhóm nào dễ bị bỏ sót nhất?

Trong **108 CVE**, ngay cả khi gộp tất cả các công cụ SAST lại, vẫn có **36 / 108 CVE (33.3%)** bị bỏ sót ở mức *strict* và **28 / 108 CVE (25.9%)** bị **lọt lưới hoàn toàn** (không công cụ nào phát hiện dù chỉ một phần):

| Hạng dễ sót | Nhóm lỗ hổng (`Type` / CWE) | Số CVE (% trên 108) | Bị bỏ sót hoàn toàn (*Missed All*) | Bị bỏ sót mức *Strict* | Kết quả chạy Colab (`TP` của 6 công cụ) |
| :-: | :--- | :---: | :---: | :---: | :--- |
| **1 (Khó nhất)** | **Cross-Site Scripting (`CWE-79`)** | 22 (**20.4%**) | **14 / 22 (63.6%)** | **15 / 22 (68.2%)** | Semgrep `8`, Bearer `3`, Bandit `3`, CodeQL `3`, Dlint `0`, DevSkim `0` |
| **2** | **Path Traversal (`CWE-22`)** | 29 (**26.9%**) | **10 / 29 (34.5%)** | **10 / 29 (34.5%)** | CodeQL `15`, Bearer `13`, Bandit `3`, Dlint `2`, Semgrep `0`, DevSkim `0` |
| **3** | **Deserialization (`CWE-502`)** | 10 (**9.3%**) | **2 / 10 (20.0%)** | **2 / 10 (20.0%)** | Semgrep `8`, Bearer `6`, Dlint `5`, DevSkim `5`, Bandit `4`, CodeQL `0` |
| **4** | **SQL Injection (`CWE-89`)** | 10 (**9.3%**) | **1 / 10 (10.0%)** | **7 / 10 (70.0%)** | Bandit `5`, Semgrep `3`, Bearer `3`, CodeQL `0`, Dlint `0`, DevSkim `0` |
| **5** | **Code Injection (`CWE-94`)** | 20 (**18.5%**) | **1 / 20 (5.0%)** | **1 / 20 (5.0%)** | Semgrep `17`, Dlint `13`, DevSkim `10`, Bearer `9`, CodeQL `7`, Bandit `6` |
| **6** | **OS Command Injection (`CWE-78`)** | 9 (**8.3%**) | **0 / 9 (0.0%)** | **1 / 9 (11.1%)** | Semgrep `8`, Bandit `8`, Dlint `6`, Bearer `5`, CodeQL `1`, DevSkim `0` |
| **7 (Dễ nhất)** | **Command Injection (`CWE-77`)** | 8 (**7.4%**) | **0 / 8 (0.0%)** | **0 / 8 (0.0%)** | Semgrep `8`, Bandit `8`, Bearer `7`, Dlint `4`, CodeQL `3`, DevSkim `0` |

> Chỉ riêng **XSS (`14 CVE`) + Path Traversal (`10 CVE`)** đã chiếm **24 / 28 CVE (85.7%)** tổng số lỗ hổng bị lọt lưới hoàn toàn bởi toàn bộ SAST truyền thống.

### Danh sách đầy đủ 28 CVE bị lọt lưới hoàn toàn bởi tất cả SAST
- **Cross-Site Scripting (14 CVE):** `CVE-2024-41656`, `CVE-2021-26947`, `CVE-2018-15635`, `CVE-2024-7008`, `CVE-2024-27133`, `CVE-2024-27132`, `CVE-2020-11001`, `CVE-2024-27306`, `CVE-2018-1000559`, `CVE-2016-10516`, `CVE-2024-41810`, `CVE-2022-39348`, `CVE-2022-24710`, `CVE-2024-41675`.
- **Path Traversal (10 CVE):** `CVE-2021-34363`, `CVE-2024-39330`, `CVE-2021-45452`, `CVE-2017-9416`, `CVE-2024-1561`, `CVE-2024-6781`, `CVE-2024-3573`, `CVE-2022-35920`, `CVE-2024-23334`, `CVE-2023-41040`.
- **Deserialization (2 CVE):** `CVE-2024-37058`, `CVE-2012-4406`.
- **Code Injection (1 CVE):** `CVE-2023-37274`.
- **SQL Injection (1 CVE):** `CVE-2024-4890`.

---

## 4. Nhóm lỗi nào dễ bị Báo động giả (False Positive) trên 98 bản vá nhất?

Thống kê số lượt báo động giả trên 98 tệp đã vá (`*-fix`) từ kết quả tái hiện 6 công cụ trên Colab:

| Nhóm lỗ hổng | Semgrep FP | Bearer FP | Bandit FP | CodeQL FP | Dlint FP | DevSkim FP | Tổng lượt FP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Path Traversal (`CWE-22`)** | 0 | **11** | 2 | **9** | 2 | 0 | **24** |
| **Code Injection (`CWE-94`)** | 6 | 6 | 4 | 1 | 5 | 1 | **23** |
| **Command Injection (`CWE-77`)** | 6 | 6 | 6 | 3 | 0 | 0 | **21** |
| **Deserialization (`CWE-502`)** | **7** | 4 | 2 | 0 | 4 | 3 | **20** |
| **OS Command Injection (`CWE-78`)** | 5 | 1 | **8** | 1 | 2 | 0 | **17** |
| **Cross-Site Scripting (`CWE-79`)** | **7** | 2 | 2 | 1 | 0 | 0 | **12** |
| **SQL Injection (`CWE-89`)** | 3 | 3 | 5 | 0 | 0 | 0 | **11** |

---

## 5. Phân tích theo 62 Kho mã nguồn (GitHub Repos) & Loại Dự án (`Project Type`)

### 5.1. Các repo có nhiều CVE nhất & khó phát hiện nhất đối với SAST

| Repo GitHub | Tổng CVE | Bị bỏ sót hoàn toàn (*Missed All*) | Bị bỏ sót mức *Strict* | Các CVE bị bỏ sót hoàn toàn |
| :--- | :---: | :---: | :---: | :--- |
| **`mlflow/mlflow`** *(Đông CVE nhất)* | **11** | **4 / 11 (36.4%)** | **5 / 11** | `CVE-2024-37058` (Deser), `CVE-2024-3573` (Path), `CVE-2024-27132` & `27133` (XSS) |
| **`odoo/odoo`** | **5** | **3 / 5 (60.0%)** | **4 / 5** | `CVE-2021-26947` (XSS), `CVE-2018-15635` (XSS), `CVE-2017-9416` (Path) |
| **`django/django`** | **5** | **2 / 5 (40.0%)** | **4 / 5** | `CVE-2024-39330` (Path), `CVE-2021-45452` (Path) *(cộng 2 SQLi chỉ partial)* |
| **`kovidgoyal/calibre`** | **3** | **2 / 3 (66.7%)** | **2 / 3** | `CVE-2024-7008` (XSS), `CVE-2024-6781` (Path) |
| **`aio-libs/aiohttp`** | **2** | **2 / 2 (100.0%)** | **2 / 2** | `CVE-2024-27306` (XSS), `CVE-2024-23334` (Path) |
| **`twisted/twisted`** | **2** | **2 / 2 (100.0%)** | **2 / 2** | `CVE-2024-41810` (XSS), `CVE-2022-39348` (XSS) |
| **`hhyo/Archery`** | **3** | **0 / 3 (0.0%)** | **3 / 3 (100%)** | 3 lỗi SQL Injection đều chỉ `partial detected` |
| **`wagtail/wagtail`** | **2** | **1 / 2 (50.0%)** | **1 / 2** | `CVE-2020-11001` (XSS) |
| **`BerriAI/litellm`** | **2** | **1 / 2 (50.0%)** | **1 / 2** | `CVE-2024-4890` (SQLi) |

*(11 repo 1-CVE bị bỏ sót 100%: `Significant-Gravitas/AutoGPT`, `getsentry/sentry`, `gradio-app/gradio`, `nvbn/thefuck`, `pallets/werkzeug`, `sanic-org/sanic`, `gitpython-developers/GitPython`, `openstack/swift`, `ckan/ckan`, `WeblateOrg/weblate`, `qutebrowser/qutebrowser`).*

### 5.2. Phân bố tỷ lệ bỏ sót theo Loại dự án (`Project Type`)

| Loại dự án (`Project Type`) | Tổng CVE | Bị bỏ sót hoàn toàn (*Missed All*) | Bị bỏ sót mức *Strict* |
| :--- | :---: | :---: | :---: |
| **`web apps`** | 5 | **3 (60.0%)** | **4 (80.0%)** |
| **`web framework`** *(Django, aiohttp, Twisted, Sanic, Werkzeug)* | 11 | **6 (54.5%)** | **8 (72.7%)** |
| **`app`** | 2 | **1 (50.0%)** | **1 (50.0%)** |
| **`dev framework`** | 7 | **3 (42.9%)** | **3 (42.9%)** |
| **`ui framework`** | 3 | **1 (33.3%)** | **1 (33.3%)** |
| **`command line tool`** | 11 | **3 (27.3%)** | **3 (27.3%)** |
| **`manage/monitor platform`** *(MLflow, Odoo, Sentry, Airflow…)* | 37 | **10 (27.0%)** | **14 (37.8%)** |
| **`llm framework`** | 8 | **1 (12.5%)** | **1 (12.5%)** |
| **`webui`** | 13 | **0 (0.0%)** | **0 (0.0%)** |
| **`ai library`** | 6 | **0 (0.0%)** | **0 (0.0%)** |
| **`ORM`** | 1 | **0 (0.0%)** | **1 (100.0%)** |

---

## 6. Thống kê 3 Nguyên nhân Gốc rễ khiến SAST bỏ sót (7 công cụ × 108 CVE)

Trên tổng số **563 lượt bỏ sót có gán mã nguyên nhân** trong bảng gốc của PySASTBench:
1. **`RC1` — Thiếu luật / thiếu khai báo source-sink (`355 lượt — 63.1%`):** Nguyên nhân lớn nhất (chủ yếu ở Bandit, DevSkim, Dlint, Bearer, Semgrep khi gặp API thư viện mới hoặc `interface-source`).
2. **`RC2` — Dòng dữ liệu/điều khiển phức tạp & tính chất động của Python (`113 lượt — 20.1%`):** Chủ yếu đánh gục `CodeQL` và `Pysa` trên các framework lớn (Django, Odoo, MLflow).
3. **`RC3` — Điểm chìm ngầm định & hạn chế ngữ nghĩa (`95 lượt — 16.9%`):** Nguyên nhân chính gây sót XSS (ghép chuỗi HTML thủ công) và gây báo động giả (FP) trên các bản vá.
