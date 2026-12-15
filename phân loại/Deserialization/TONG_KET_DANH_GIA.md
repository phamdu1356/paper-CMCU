# Báo cáo Tổng kết & Đánh giá Toàn diện: Nhóm Deserialization (CWE-502)

**Dự án:** Nghiên cứu & Đánh giá Tập dữ liệu Chuẩn hóa PySASTBench 108 Real-World CVEs.  
**Nhóm phụ trách:** Nhóm 04 — Deserialization of Untrusted Data (10 CVE).  
**Thời điểm hoàn tất:** Ngày 01/11/2026.  
**Thực hiện:**
- **Agent 01:** CVE Information Gathering Specialist (Thu thập & Chuẩn hóa Hồ sơ).
- **Agent 02:** Senior Security & Vulnerability Evaluator (Thẩm định Rủi ro Bảo mật & Bề mặt Khai thác).
- **Agent 03:** SAST & Benchmark Evaluation Specialist (Đánh giá Năng lực Công cụ Kiểm thử Tĩnh).

---

## 1. Tóm tắt Điều hành (Executive Summary)

Nhóm lỗ hổng `Deserialization` bao gồm 10 lỗ hổng nghiêm trọng trong thế giới thực, phân bố trên các dự án phần mềm nguồn mở nền tảng từ hạ tầng điện toán đám mây cổ điển (OpenStack), hệ thống hoạch định doanh nghiệp (Odoo), bộ lập lịch dữ liệu (Apache Airflow), cho đến các khung làm việc Trí tuệ Nhân tạo hiện đại (Meta ParlAI, Hugging Face Transformers, MLflow).

### Các Phát hiện Trọng yếu:
1. **100% Khả năng Thực thi Mã Tùy ý (Arbitrary Code Execution):** Cả 10/10 CVE đều dẫn tới việc kiểm soát hoàn toàn tiến trình ứng dụng nếu giải tuần tự hóa thành công dữ liệu không tin cậy.
2. **Sự dịch chuyển Trọng tâm sang Chuỗi Cung ứng AI/ML:** Có tới **7/10 CVE (70%)** phát sinh trong các thư viện AI/ML/LLM (Hugging Face, MLflow, ParlAI). Việc chia sẻ mô hình, tokenizer, checkpoint và pipeline trên các nền tảng mở như Hugging Face Hub hay MLflow Tracking Server đang trở thành vector tấn công hàng đầu thay thế cho các lỗ hổng web truyền thống.
3. **Nghịch lý Phân tích Tĩnh (The SAST Paradox):**
   - Các công cụ đối sánh mẫu cú pháp đơn giản (**Semgrep: 60%**, **Bearer: 50%**, **Dlint: 50%**) đạt hiệu quả phát hiện cao hơn vượt trội so với các công cụ phân tích luồng dữ liệu liên thủ tục tiên tiến nhất (**CodeQL: 0%**, **Pysa: 0%**).
   - Nguyên nhân: Các công cụ Taint sâu bị chặn đứng bởi hai rào cản lớn:
     * `interface-source (RC1)`: Không thể nhận diện đầu vào của các hàm thư viện dùng chung là Untrusted Source.
     * `complex d/c-f source (RC2)`: Đồ thị luồng dữ liệu bị đứt gãy trong các kiến trúc phức tạp (Event loops, ORM, raw socket reading).
4. **Điểm mù Sink Hiện đại (Modern Sink Blind Spot):**
   - Sự thất bại hoàn toàn (0/7 công cụ) trên **CVE-2024-37058** đã phơi bày một lỗ hổng nghiêm trọng trong các bộ quy tắc SAST hiện nay: Không có bất kỳ công cụ nào nhận diện `cloudpickle.load` là một điểm giải tuần tự hóa nguy hiểm!
   - Tương tự, chỉ duy nhất **Bandit** (nhờ quy tắc B614) nhận diện được `torch.load` trong **CVE-2024-37059**.

---

## 2. Ma trận Toàn diện 10 CVE Deserialization

| Mã CVE | Sản phẩm | Thành phần / Hàm tổn thương | Cơ chế Sink | CVSS NVD | CVSS Nguồn khác | Bản vá cốt lõi | SAST phát hiện |
|:---|:---|:---|:---|:---:|:---:|:---|:---:|
| [CVE-2012-4406](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2012-4406) | OpenStack Swift | `swift/common/memcached.py:MemcacheRing.get` | `pickle.loads` (socket cache) | **9.8** (Crit) | Red Hat (n/a) | Chuyển sang JSON (`JSON_FLAG=2`) | 0/7 (0%) |
| [CVE-2017-10803](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2017-10803) | Odoo | `addons/.../anonymize_wizard.py:anonymize_database` | `cPickle.loads` (archive import) | **6.5** (Med) | v2: 8.5 (High) | Thay thế định dạng / Gỡ module | 2/7 (29%) |
| [CVE-2021-39207](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2021-39207) | Meta ParlAI | `parlai/.../config.py:parse_configuration_file` | `yaml.load` (PyYAML unsafe) | **8.4** (High) | GHSA: 8.4 (High) | Chuyển sang `yaml.safe_load` | 2/7 (29%) |
| [CVE-2023-50943](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2023-50943) | Apache Airflow | `airflow/models/xcom.py:_deserialize_value` | `pickle.loads` (fallback bypass) | **7.5** (High) | Apache: Low | Xóa bỏ khối fallback `pickle.loads` | 3/7 (43%) |
| [CVE-2023-6730](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2023-6730) | HF Transformers | `src/.../tokenization_transfo_xl.py` | `pickle.load` (tokenizer vocab) | **8.8** (High) | huntr: 9.0 (Crit) | Gác sau `trust_remote_code=True` | 5/7 (71%) |
| [CVE-2023-7018](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2023-7018) | HF Transformers | `src/.../retrieval_rag.py:LegacyIndex._load_passages` | `pickle.load` (RAG index) | **7.8** (High) | huntr: 9.6 (Crit) | Gác sau `trust_remote_code=True` | 5/7 (71%) |
| [CVE-2024-3568](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2024-3568) | HF Transformers | `src/.../modeling_tf_utils.py:load_repo_checkpoint` | `pickle.load` (TF checkpoint) | **9.6** (Crit) | huntr: 3.4 (Low) | Xóa bỏ hàm `load_repo_checkpoint` | 3/7 (43%) |
| [CVE-2024-37058](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2024-37058) | MLflow | `mlflow/langchain/utils.py:_load_from_pickle` | `cloudpickle.load` (AgentExecutor) | **8.8** (High) | HiddenLayer: 8.8 | Hạn chế cloudpickle / Advisory | **0/7 (0%)** |
| [CVE-2024-37059](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2024-37059) | MLflow | `mlflow/pytorch/__init__.py:_load_model` | `torch.load` (PyTorch model) | **8.8** (High) | HiddenLayer: 8.8 | Thêm `weights_only=True` | 1/7 (14%) |
| [CVE-2024-37060](file:///home/pham-du/code/scicentist/paper/phân%20loại/Deserialization/CVE-2024-37060) | MLflow | `mlflow/pipelines/cards/__init__.py:BaseCard.load` | `pickle.load` (Recipe card) | **8.8** (High) | HiddenLayer: 8.8 | Chuyển sang định dạng an toàn | 3/7 (43%) |

---

## 3. Tổng hợp Đánh giá Chuyên sâu từ Agent 02 (Bảo mật & Khai thác)

### 3.1. Thẩm định Sai lệch Điểm số CVSS
Agent 02 xác định nguyên nhân chính của các xung đột điểm số:
- **Xung đột Mô hình Truyền thống vs Chuỗi Cung ứng AI:** Điển hình là **CVE-2024-3568** (NVD 9.6 Critical vs huntr 3.4 Low). Đánh giá cũ coi việc nạp checkpoint là hành động quản trị nội bộ (`PR:H/AV:L`), trong khi NVD nhận diện chính xác rằng Hugging Face Hub biến checkpoint thành một kênh tiếp xúc mạng công cộng (`AV:N/PR:N/UI:R`).
- **Xung đột Mô hình Tin cậy Nội bộ vs Ranh giới Cấu hình:** Điển hình là **CVE-2023-50943** (NVD 7.5 High vs Apache Low). Apache cho rằng DAG author đã có quyền, nhưng NVD chỉ ra rằng cờ `enable_xcom_pickling=False` là một cam kết an ninh của sản phẩm, việc bypass cờ này làm suy sụp ranh giới bảo mật đã tuyên bố.

### 3.2. Đánh giá Chất lượng Bản vá
Agent 02 chia các giải pháp thành 3 nhóm:
- **Tuyệt đối an toàn (Loại A):** Chuyển sang JSON (**CVE-2012-4406**), `yaml.safe_load` (**CVE-2021-39207**), hoặc xóa hàm nguy hiểm (**CVE-2024-3568**).
- **Vá logic đúng đắn (Loại B):** Xóa bỏ fallback unpickle trong Airflow (**CVE-2023-50943**).
- **Phòng thủ có điều kiện / Chuyển giao rủi ro (Loại C):** Gác sau `trust_remote_code=True` (**CVE-2023-6730**, **CVE-2023-7018**). Người dùng thường xuyên bị "đánh lừa" kích hoạt cờ này để chạy mô hình.

---

## 4. Tổng hợp Đánh giá Chuyên sâu từ Agent 03 (SAST & Benchmark)

### 4.1. Bảng Xếp hạng Năng lực Công cụ SAST

```
1. Semgrep   : [██████░░░░] 60% (6/10) - Dẫn đầu nhờ nhận diện mẫu cú pháp linh hoạt
2. Bearer    : [█████░░░░░] 50% (5/10) - Hiệu quả cao trên các hàm pickle tiêu chuẩn
3. Dlint     : [█████░░░░░] 50% (5/10) - Linter chuyên sâu Python, bắt tốt PyYAML và pickle
4. Bandit    : [████░░░░░░] 40% (4/10) - Xuất sắc với rule B614 (torch.load) và B506 (yaml.load)
5. DevSkim   : [████░░░░░░] 40% (4/10) - Regex/AST matcher cơ bản của Microsoft
6. CodeQL    : [░░░░░░░░░░]  0% (0/10) - Bế tắc trước interface-source và ORM complex d/c-f
7. Pysa      : [░░░░░░░░░░]  0% (0/10) - Tương tự CodeQL, thiếu taint source trong library mode
```

### 4.2. Giải trình Thất bại Kỹ thuật
- **Sự cố `interface-source (RC1)` (60% số ca):** Cho thấy giới hạn lớn nhất của Taint Analysis hiện nay là chỉ tập trung vào các ứng dụng Web nguyên khối (Monolith Web Apps). Khi đối mặt với hệ sinh thái thư viện mã nguồn mở hiện đại, công cụ không có khái niệm "bất kỳ tham số công khai nào đều có thể bị ô nhiễm".
- **Sự cố `cloudpickle`:** Cảnh báo đỏ cho các đơn vị phát triển công cụ SAST. Sự thiếu vắng quy tắc nhận diện `cloudpickle` trong toàn bộ 7 công cụ là một lỗ hổng phương pháp luận nghiêm trọng cần được khắc phục ngay lập tức.

---

## 5. Khuyến nghị Hành động (Actionable Recommendations)

1. **Dành cho Lập trình viên & Kỹ sư MLOps:**
   - Cấm hoàn toàn việc sử dụng `pickle`, `cPickle`, và `cloudpickle` cho bất kỳ dữ liệu nào nhận từ mạng, cache dùng chung, hoặc chia sẻ giữa các người dùng.
   - Thay thế triệt để bằng các định dạng an toàn: **JSON**, **Protobuf**, **Arrow/Parquet**, và **Safetensors**.
   - Khi bắt buộc phải dùng PyTorch, luôn luôn cấu hình tường minh `torch.load(..., weights_only=True)`.
   - Với PyYAML, luôn luôn sử dụng `yaml.safe_load()`.

2. **Dành cho Chuyên gia An ninh Phần mềm & Tác giả SAST Rules:**
   - Bổ sung ngay các sink mở rộng: `cloudpickle.load`, `cloudpickle.loads`, `joblib.load`, `torch.load` vào bộ quy tắc CWE-502.
   - Viết các mô hình Taint Source tùy biến cho CodeQL để mô hình hóa các hàm nạp mô hình của Hugging Face (`from_pretrained`) và MLflow (`load_model`) như là Untrusted Entrypoints.

3. **Dành cho Nhóm Nghiên cứu PySASTBench:**
   - Toàn bộ hồ sơ nguồn, bản ghi NVD API, diff mã nguồn và ma trận đánh giá cho 10 CVE Deserialization đã được Agent 01, 02 và 03 chuẩn hóa đầy đủ, minh bạch và có thể tái kiểm chứng 100%.
