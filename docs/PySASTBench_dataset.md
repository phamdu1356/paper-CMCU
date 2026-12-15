# PySASTBench — Hồ sơ paper và dataset

> **Thuộc đề tài:** Xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn (xem [README.md](README.md)).

Đối chiếu ngày 29/10/2026.

## Paper

- **Tên:** An Empirical Study on Static Application Security Testing (SAST) Tools for Python.
- **Tác giả:** Zhuohang Liu, Zhi Wang, Haotong Liu, Wanpeng Li.
- **Hội nghị:** ICSE 2026, Research Track; trang 3673–3685.
- **DOI:** https://doi.org/10.1145/3744916.3773110.
- **Giải thưởng:** Distinguished Paper Award, theo trang hội nghị.
- **Câu hỏi nghiên cứu, diễn đạt lại:** Các công cụ SAST cho Python phát hiện lỗ hổng thực tế hiệu quả đến đâu, chi phí phân tích ra sao, và nguyên nhân bỏ sót là gì?
- **Thiết kế:** Chọn 8 công cụ từ 117 ứng viên; đánh giá trên dữ liệu tổng hợp và thực tế; phân tích nguyên nhân kết quả phát hiện.
- **Kết quả được abstract báo cáo:** Không công cụ đơn lẻ nào phát hiện quá 40% lỗ hổng thực tế; hợp nhất tất cả công cụ đạt 66,7%.

Nguồn: [Trang ICSE chính thức](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/30/An-Empirical-Study-on-Static-Application-Security-Testing-SAST-Tools-for-Python), [hồ sơ công bố của tác giả tại Liverpool](https://www.liverpool.ac.uk/people/wanpeng-li/research-outputs).

## Dataset thực tế: xác minh trực tiếpA

**Đúng: 108 CVE-ID khác nhau trên 62 repository Python.** Đã đếm bằng trình đọc CSV trên metadata chính thức, không chỉ dựa vào ảnh. 108 là số CVE, không phải 108 loại CWE.

- Metadata gốc: [RealworldDataset.csv](https://github.com/Victor725/PySASTBench/blob/main/RealworldDataset.csv).
- Bản lưu cục bộ: `PySASTBench_RealworldDataset.csv`, giữ nguyên các giá trị gốc.
- Git blob SHA của metadata đã đọc: `dc2ffb78240da00012faa830289a0c3a63089261`.
- Mỗi dòng tương ứng một CVE; có thể chỉ ra nhiều vị trí hàm/tệp.

### Phân bố theo trường Type

| Nhãn gốc | Số CVE |
|---|---:|
| path traversal | 29 |
| cross-site scripting | 22 |
| code injection | 20 |
| Deserialization | 10 |
| sql injection | 10 |
| OS Command Injection | 9 |
| Command Injection | 8 |
| **Tổng** | **108** |

Giữ riêng hai nhãn Command Injection vì CSV phân biệt chúng; không tự gộp hoặc thay nhãn CWE.

### Các trường metadata

| Trường | Nội dung |
|---|---|
| CVE | URL hồ sơ CVE |
| CWE Type | Mã CWE, có thể nhiều mã |
| Type | Nhãn nhóm lỗ hổng |
| vul position | Đường dẫn tệp và hàm/phương thức |
| project | URL repository |
| Bearer_reason, DevSkim_reason, Dlint_reason, Bandit_reason, Semgrep_reason, Codeql_reason, Pysa_reason | Chú giải phát hiện hoặc nguyên nhân bỏ sót theo công cụ |
| Project Type | Nhóm ứng dụng/dự án |
| Version | Thông tin phiên bản; có ô trống hoặc mô tả tự do |

CSV có chú giải của 7 công cụ; không có cột `Snyk_reason`. Không tự suy ra kết quả Snyk từ các cột còn lại.

### Chất lượng metadata cần chú ý

- Một số ô `project` nối lặp cùng URL nhiều lần, ví dụ Django. Khi đếm 62 dự án, lấy URL GitHub đầu tiên của từng ô. Bản CSV lưu giữ nguyên dữ liệu.
- Trường `Version` không phải schema phiên bản máy đọc thống nhất; có cả thông tin phiên bản sửa lỗi. Không mặc định mọi giá trị đều là phiên bản có lỗi cần checkout.
- Một số mã CWE dùng dấu phẩy và dấu chấm phẩy cùng lúc. Cần chuẩn hóa có kiểm chứng.
- Chú giải `detected`, `partial detected` và các mã RC khác nhau không nên quy đổi nhị phân khi chưa đọc tiêu chí đánh giá đầy đủ.
- Chưa kiểm chứng độc lập từng ánh xạ CVE–repository–vị trí mã với advisory và patch gốc.

## Dữ liệu tổng hợp

[SyntheticDataset.csv](https://github.com/Victor725/PySASTBench/blob/main/SyntheticDataset.csv) chứa **120 mục**, gồm 20 mục cho mỗi mã CWE: **22, 77, 79, 89, 94, 502**. Các cột là `TestCase`, `CWE Type`, `Vul Position`. Mã nguồn nằm trong thư mục [SyntheticDataset](https://github.com/Victor725/PySASTBench/tree/main/SyntheticDataset).

Con số 120 là số mục metadata, không phải số CVE. Không gộp trực tiếp với 108 CVE để gọi thành 228 CVE.

## Công cụ theo README của artifact

| Công cụ | Phiên bản nghiên cứu |
|---|---|
| DevSkim | 1.0.59 |
| Dlint | 0.16.0 |
| Bandit | 1.8.0 |
| Bearer | 1.49.0 |
| CodeQL | 2.20.0 |
| Pysa | 0.9.23 |
| Semgrep | 1.101.0 |
| Snyk | 1.1293.1 |

Nguồn: [README PySASTBench](https://github.com/Victor725/PySASTBench). Đây là phiên bản artifact báo cáo, không phải khuyến nghị dùng phiên bản hiện hành.

## Tải dữ liệu thực tế

- [Zenodo: CVE in Python Programs](https://zenodo.org/records/17936545).
- Tệp: `RealworldDataset.zip`, dung lượng hiển thị **6,2 GB**.
- Phiên bản: **v1**, công bố **15/12/2025**.
- MD5 được Zenodo công bố: `ee786a8cde647a5469a0894d4db67383`.
- Kho mã và metadata: [Victor725/PySASTBench](https://github.com/Victor725/PySASTBench).

Chưa tải hoặc giải nén gói 6,2 GB trong lần tra cứu này. Chưa xác minh giấy phép riêng của gói dữ liệu; cần kiểm tra quyền sử dụng từng dự án khi phân phối lại.

## Giới hạn đối chiếu và gợi ý sử dụng

Thông tin trên dựa trên trang hội nghị, hồ sơ tác giả và artifact. Chưa đọc được toàn văn paper trong lần tra cứu này, nên chưa khẳng định quy trình lọc CVE, số người gán nhãn, thời gian thu thập hoặc chi tiết tiêu chí chấm điểm.

Nếu dùng làm benchmark mới, nên cố định snapshot/commit, đối chiếu advisory và bản vá, tách dữ liệu theo dự án, và báo cáo riêng lỗi chạy công cụ với lỗi bỏ sót. Nếu dùng để huấn luyện, cần tự thiết kế chia tập và kiểm soát trùng mã; việc có CVE-ID không tự bảo đảm nhãn ở cấp dòng/hàm.

## Danh mục đầy đủ 108 CVE

Bảng bên dưới sinh từ CSV chính thức. URL dự án được rút về URL GitHub đầu tiên để dễ đọc; các trường khác giữ nội dung nguồn. Bản CSV kèm theo chứa thêm chú giải từng công cụ và các trường nguyên gốc.

| # | CVE | Dự án | CWE | Loại | Vị trí | Phiên bản (nguyên văn) |
|---|---|---|---|---|---|---|
| 1 | [CVE-2023-37274](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-37274) | [Significant-Gravitas/AutoGPT](https://github.com/Significant-Gravitas/AutoGPT) | 94;664,707 | code injection | autogpt/commands/execute_code.py:execute_python_file | 0.4.1 |
| 2 | [CVE-2024-31462](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-31462) | [AUTOMATIC1111/stable-diffusion-webui](https://github.com/AUTOMATIC1111/stable-diffusion-webui) | 22;664 | path traversal | modules/ui_extensions.py:save_config_state | 1.7.0 |
| 3 | [CVE-2024-3568](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-3568) | [huggingface/transformers](https://github.com/huggingface/transformers) | 502;664 | Deserialization | src/transformers/modeling_tf_utils.py:TFPreTrainedModel.load_repo_checkpoint | - |
| 4 | [CVE-2023-7018](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-7018) | [huggingface/transformers](https://github.com/huggingface/transformers) | 502;664 | Deserialization | src/transformers/models/deprecated/transfo_xl/tokenization_transfo_xl.py:TransfoXLTokenizer.__init__; src/transformers/models/deprecated/transfo_xl/tokenization_transfo_xl.py:TransfoXLCorpus.get_lm_corpus; src/transformers/models/rag/retrieval_rag.py:LegacyIndex._load_passages | prior to 4.36 |
| 5 | [CVE-2023-6730](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-6730) | [huggingface/transformers](https://github.com/huggingface/transformers) | 502;664 | Deserialization | src/transformers/models/deprecated/transfo_xl/tokenization_transfo_xl.py:TransfoXLTokenizer.__init__; src/transformers/models/deprecated/transfo_xl/tokenization_transfo_xl.py:TransfoXLCorpus.get_lm_corpus; src/transformers/models/rag/retrieval_rag.py:LegacyIndex._load_passages | prior to 4.36 |
| 6 | [CVE-2021-34363](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-34363) | [nvbn/thefuck](https://github.com/nvbn/thefuck) | 22;664 | path traversal | thefuck/rules/dirty_untar.py:side_effect; thefuck/rules/dirty_unzip.py:side_effect | before 3.31 |
| 7 | [CVE-2022-45907](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-45907) | [pytorch/pytorch](https://github.com/pytorch/pytorch) | 94;664,707 | code injection | torch/jit/annotations.py:parse_type_line | — |
| 8 | [CVE-2024-22423](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-22423) | [yt-dlp/yt-dlp](https://github.com/yt-dlp/yt-dlp) | 78;707 | OS Command Injection | yt_dlp/postprocessor/exec.py:ExecPP.run | yt-dlp version 2024.04.09 fixes this issue |
| 9 | [CVE-2023-40581](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40581) | [yt-dlp/yt-dlp](https://github.com/yt-dlp/yt-dlp) | 78;707 | OS Command Injection | yt_dlp/postprocessor/exec.py:ExecPP.run | yt-dlp version 2023.09.24 fixes this issue |
| 10 | [CVE-2024-39330](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-39330) | [django/django](https://github.com/django/django) | 22;664 | path traversal | django/core/files/storage/base.py:Storage.save | Django 5.0 before 5.0.7 and 4.2 before 4.2.14 |
| 11 | [CVE-2022-34265](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-34265) | [django/django](https://github.com/django/django) | 89;707 | sql injection | django/db/backends/mysql/operations.py:date_extract_sql; django/db/backends/oracle/operations.py:date_extract_sql; django/db/backends/postgresql/operations.py:date_extract_sql; django/db/backends/sqlite3/operations.py:date_extract_sql | Django 3.2 before 3.2.14 and 4.0 before 4.0.6 |
| 12 | [CVE-2022-28347](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-28347) | [django/django](https://github.com/django/django) | 89;707 | sql injection | django/db/backends/postgresql/operations.py:explain_query_prefix | Django 2.2 before 2.2.28, 3.2 before 3.2.13, and 4.0 before 4.0.4 |
| 13 | [CVE-2021-45452](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-45452) | [django/django](https://github.com/django/django) | 22;664 | path traversal | django/core/files/storage.py:Storage._save | Django 2.2 before 2.2.26, 3.2 before 3.2.11, and 4.0 before 4.0.1 |
| 14 | [CVE-2021-33203](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-33203) | [django/django](https://github.com/django/django) | 22;664 | path traversal | django/contrib/admindocs/views.py:TemplateDetailView.get_context_data | Django before 2.2.24, 3.x before 3.1.12, and 3.2.x before 3.2.4 |
| 15 | [CVE-2024-41656](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-41656) | [getsentry/sentry](https://github.com/getsentry/sentry) | 79;707 | cross-site scripting | src/sentry/integrations/mixins/issues.py:IssueBasicMixin.map_external_issues_to_annotations; src/sentry/models/platformexternalissue.py:PlatformExternalIssue.get_annotations_for_group_list; src/sentry/plugins/bases/issue.py:IssueTrackingPlugin.tags; src/sentry/plugins/bases/issue2.py:IssueTrackingPlugin2.tags | Starting in version 10.0.0 and prior to version 24.7.1 |
| 16 | [CVE-2021-26947](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-26947) | [odoo/odoo](https://github.com/odoo/odoo) | 79;707 | cross-site scripting | addons/auth_signup/controllers/main.py:AuthSignupHome.web_auth_signup; addons/web/controllers/main.py:Home.web_login | Odoo Community 15.0 and Odoo Enterprise 15.0 |
| 17 | [CVE-2018-15635](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-15635) | [odoo/odoo](https://github.com/odoo/odoo) | 79;707 | cross-site scripting | addons/mail/wizard/invite.py:Invite.default_get | Odoo Community 12.0 and earlier, and Odoo Enterprise 12.0 and earlier |
| 18 | [CVE-2018-15634](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2018-15634) | [odoo/odoo](https://github.com/odoo/odoo) | 79;707 | cross-site scripting | addons/web/controllers/main.py:Binary.upload; addons/web/controllers/main.py:Binary.upload_attachment | Odoo Community 14.0 and earlier and Odoo Enterprise 14.0 and earlier |
| 19 | [CVE-2017-9416](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-9416) | [odoo/odoo](https://github.com/odoo/odoo) | 22;664 | path traversal | odoo/tools/misc.py:_fileopen | Odoo 8.0, 9.0, and 10.0 |
| 20 | [CVE-2017-10803](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-10803) | [odoo/odoo](https://github.com/odoo/odoo) | 502;664 | Deserialization | addons/anonymization/wizard/anonymize_wizard.py:IrModelFieldsAnonymizeWizard.anonymize_database | Odoo 8.0, Odoo Community Edition 9.0 and 10.0, and Odoo Enterprise Edition 9.0 and 10.0 |
| 21 | [CVE-2024-39877](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-39877) | [apache/airflow](https://github.com/apache/airflow) | 94;664,707 | code injection | airflow/models/dag.py:DAG.get_doc_md | 2.4.0, and versions before 2.9.3 |
| 22 | [CVE-2024-39863](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-39863) | [apache/airflow](https://github.com/apache/airflow) | 79;707 | cross-site scripting | airflow/www/views.py:ProviderView._clean_description | versions before 2.9.3 |
| 23 | [CVE-2023-50943](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-50943) | [apache/airflow](https://github.com/apache/airflow) | 502;664 | Deserialization | airflow/models/xcom.py:BaseXCom._deserialize_value | versions before 2.8.1 |
| 24 | [CVE-2024-4181](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-4181) | [run-llama/llama_index](https://github.com/run-llama/llama_index) | 94;664,707 | code injection | llama-index-integrations/llms/llama-index-llms-rungpt/llama_index/llms/rungpt/base.py:RunGptLLM.stream_complete.gen; llama-index-integrations/llms/llama-index-llms-rungpt/llama_index/llms/rungpt/base.py:RunGptLLM.stream_chat.gen | version 0.9.47 |
| 25 | [CVE-2024-3271](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-3271) | [run-llama/llama_index](https://github.com/run-llama/llama_index) | 94;707 | code injection | llama-index-core/llama_index/core/exec_utils.py:safe_eval | - |
| 26 | [CVE-2024-3098](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-3098) | [run-llama/llama_index](https://github.com/run-llama/llama_index) | 94;664,707 | code injection | llama-index-core/llama_index/core/exec_utils.py:safe_eval | - |
| 27 | [CVE-2023-27494](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-27494) | [streamlit/streamlit](https://github.com/streamlit/streamlit) | 79;707 | cross-site scripting | lib/streamlit/components/v1/components.py:ComponentRequestHandler.get; lib/streamlit/server/routes.py:MediaFileHandler.validate_absolute_path | versions 0.63.0 through 0.80.0 |
| 28 | [CVE-2022-35918](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-35918) | [streamlit/streamlit](https://github.com/streamlit/streamlit) | 22;664 | path traversal | lib/streamlit/components/v1/components.py:ComponentRequestHandler.get | resolved in version 1.11.1 |
| 29 | [CVE-2024-1561](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1561) | [gradio-app/gradio](https://github.com/gradio-app/gradio) | 22;664 | path traversal | gradio/routes.py:App.component_server | — |
| 30 | [CVE-2024-21520](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-21520) | [encode/django-rest-framework](https://github.com/encode/django-rest-framework) | 79;707 | cross-site scripting | rest_framework/templatetags/rest_framework.py:break_long_headers | before 3.15.2 |
| 31 | [CVE-2023-30620](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-30620) | [mindsdb/mindsdb](https://github.com/mindsdb/mindsdb) | 22;664 | path traversal | mindsdb/api/http/namespaces/file.py:File.put | addressed in release 23.2.1.0  |
| 32 | [CVE-2022-23522](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-23522) | [mindsdb/mindsdb](https://github.com/mindsdb/mindsdb) | 22;664 | path traversal | mindsdb/interfaces/storage/fs.py:S3FSStore.get | addressed in version 22.11.4.3 |
| 33 | [CVE-2023-42819](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-42819) | [jumpserver/jumpserver](https://github.com/jumpserver/jumpserver) | 22;664 | path traversal | apps/ops/api/playbook.py:PlaybookViewSet.perform_destroy; apps/ops/api/playbook.py:PlaybookViewSet.perform_create; apps/ops/api/playbook.py:PlaybookFileBrowserAPIView.get; apps/ops/api/playbook.py:PlaybookFileBrowserAPIView.post; apps/ops/api/playbook.py:PlaybookFileBrowserAPIView.patch; apps/ops/api/playbook.py:PlaybookFileBrowserAPIView.delete | addressed in version 3.6.5 |
| 34 | [CVE-2022-24065](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-24065) | [cookiecutter/cookiecutter](https://github.com/cookiecutter/cookiecutter) | 78;707 | OS Command Injection | cookiecutter/vcs.py:clone | before 2.1.1 |
| 35 | [CVE-2024-7009](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-7009) | [kovidgoyal/calibre](https://github.com/kovidgoyal/calibre) | 89;707 | sql injection | src/calibre/db/backend.py:DB.search_annotations; src/calibre/db/fts/connect.py:FTS.search; src/calibre/db/notes/connect.py:Notes.search | Calibre <= 7.15.0 |
| 36 | [CVE-2024-7008](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-7008) | [kovidgoyal/calibre](https://github.com/kovidgoyal/calibre) | 79;707 | cross-site scripting | src/calibre/srv/legacy.py:browse | Calibre <= 7.15.0 |
| 37 | [CVE-2024-6781](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-6781) | [kovidgoyal/calibre](https://github.com/kovidgoyal/calibre) | 22;664 | path traversal | src/calibre/db/backend.py:DB.copy_extra_file_to | Calibre <= 7.14.0 |
| 38 | [CVE-2021-41127](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-41127) | [RasaHQ/rasa](https://github.com/RasaHQ/rasa) | 22;664 | path traversal | rasa/model.py:unpack_model; rasa/nlu/persistor.py:Persistor._decompress; rasa/utils/io.py:unarchive | — |
| 39 | [CVE-2024-37061](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-37061) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 77;707 | Command Injection | mlflow/projects/backend/local.py:_run_entry_point | version 1.11.0 or newer |
| 40 | [CVE-2024-37060](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-37060) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 502;664 | Deserialization | mlflow/pipelines/cards/__init__.py:BaseCard.load | version 1.27.0 or newer |
| 41 | [CVE-2024-37059](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-37059) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 502;664 | Deserialization | mlflow/pytorch/__init__.py:_load_model | version 0.5.0 or newer |
| 42 | [CVE-2024-37058](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-37058) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 502;664 | Deserialization | mlflow/langchain/utils.py:_load_from_pickle | version 2.5.0 or newer |
| 43 | [CVE-2024-3573](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-3573) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 22;664 | path traversal | mlflow/utils/file_utils.py:mkdir | — |
| 44 | [CVE-2024-27133](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-27133) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 79;707 | cross-site scripting | mlflow/recipes/recipe.py:BaseRecipe._get_artifact; mlflow/recipes/steps/ingest/__init__.py:BaseIngestStep._build_step_card | — |
| 45 | [CVE-2024-27132](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-27132) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 79;707 | cross-site scripting | mlflow/recipes/recipe.py:BaseRecipe._get_artifact; mlflow/recipes/steps/ingest/__init__.py:BaseIngestStep._build_step_card | — |
| 46 | [CVE-2023-6940](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-6940) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 94;707 | code injection | mlflow/utils/file_utils.py:render_and_merge_yaml | — |
| 47 | [CVE-2023-6709](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-6709) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 94;664,707 | code injection | mlflow/recipes/cards/__init__.py:CardTab.to_html | prior to 2.9.2 |
| 48 | [CVE-2023-6568](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-6568) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 79;707 | cross-site scripting | mlflow/server/auth/__init__.py:create_user; mlflow/server/handlers.py:search_datasets_handler; mlflow/server/handlers.py:create_promptlab_run_handler | — |
| 49 | [CVE-2023-4033](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-4033) | [mlflow/mlflow](https://github.com/mlflow/mlflow) | 78;707 | OS Command Injection | mlflow/pyfunc/backend.py:PyFuncBackend.predict; mlflow/pyfunc/scoring_server/__init__.py:get_cmd | — |
| 50 | [CVE-2024-5926](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-5926) | [stitionai/devika](https://github.com/stitionai/devika) | 22;664 | path traversal | src/state.py:AgentState.get_project_files | — |
| 51 | [CVE-2024-5711](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-5711) | [stitionai/devika](https://github.com/stitionai/devika) | 79;707 | cross-site scripting | devika.py:project_files; src/apis/project.py:create_project; src/apis/project.py:delete_project; src/apis/project.py:download_project; src/apis/project.py:download_project_pdf | — |
| 52 | [CVE-2024-5548](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-5548) | [stitionai/devika](https://github.com/stitionai/devika) | 22;664 | path traversal | devika.py:project_files; src/apis/project.py:create_project; src/apis/project.py:delete_project; src/apis/project.py:download_project; src/apis/project.py:download_project_pdf | — |
| 53 | [CVE-2024-5547](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-5547) | [stitionai/devika](https://github.com/stitionai/devika) | 22;664 | path traversal | devika.py:project_files; src/apis/project.py:create_project; src/apis/project.py:delete_project; src/apis/project.py:download_project; src/apis/project.py:download_project_pdf | — |
| 54 | [CVE-2022-35920](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-35920) | [sanic-org/sanic](https://github.com/sanic-org/sanic) | 22;664 | path traversal | sanic/response.py:file; sanic/response.py:file_stream | — |
| 55 | [CVE-2023-28836](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-28836) | [wagtail/wagtail](https://github.com/wagtail/wagtail) | 79;707 | cross-site scripting | wagtail/contrib/modeladmin/views.py:InspectView.get_document_field_display; wagtail/contrib/modeladmin/forms.py:PageChoiceField.label_from_instance | — |
| 56 | [CVE-2020-11001](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-11001) | [wagtail/wagtail](https://github.com/wagtail/wagtail) | 79;707 | cross-site scripting | wagtail/admin/compare.py:RichTextFieldComparison.htmldiff; wagtail/admin/compare.py:BlockComparison.htmlvalue | — |
| 57 | [CVE-2024-5187](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-5187) | [onnx/onnx](https://github.com/onnx/onnx) | 22;664 | path traversal | onnx/hub.py:download_model_with_test_data | version 1.16.0 |
| 58 | [CVE-2024-32651](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-32651) | [dgtlmoon/changedetection.io](https://github.com/dgtlmoon/changedetection.io) | 94;664,707 | code injection | changedetectionio/notification.py:process_notification | — |
| 59 | [CVE-2024-41950](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-41950) | [deepset-ai/haystack](https://github.com/deepset-ai/haystack) | 94;664,707 | code injection | haystack/components/builders/chat_prompt_builder.py:ChatPromptBuilder.__init__; haystack/components/builders/chat_prompt_builder.py:ChatPromptBuilder.run; haystack/components/builders/prompt_builder.py:PromptBuilder.__init__; haystack/components/builders/prompt_builder.py:PromptBuilder.run; haystack/components/converters/output_adapter.py:OutputAdapter.__init__; haystack/components/converters/output_adapter.py:OutputAdapter.run; haystack/components/converters/output_adapter.py:OutputAdapter._extract_variables; haystack/components/routers/conditional_router.py:ConditionalRouter.__init__; haystack/components/routers/conditional_router.py:ConditionalRouter.run | has been fixed with Haystack 2.3.1 |
| 60 | [CVE-2023-24816](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-24816) | [ipython/ipython](https://github.com/ipython/ipython) | 78;707 | OS Command Injection | IPython/utils/terminal.py | Versions prior to 8.1.0 |
| 61 | [CVE-2024-27306](https://www.cve.org/CVERecord?id=CVE-2024-27306) | [aio-libs/aiohttp](https://github.com/aio-libs/aiohttp) | 79;707 | cross-site scripting | aiohttp/web_urldispatcher.py:StaticResource._directory_as_html | — |
| 62 | [CVE-2024-23334](https://www.cve.org/CVERecord?id=CVE-2024-23334) | [aio-libs/aiohttp](https://github.com/aio-libs/aiohttp) | 22;664 | path traversal | aiohttp/web_urldispatcher.py:StaticResource.url_for | — |
| 63 | [CVE-2021-31607](https://www.cve.org/CVERecord?id=CVE-2021-31607) | [saltstack/salt](https://github.com/saltstack/salt) | 78;707 | OS Command Injection | salt/modules/snapper.py:_is_text_file | — |
| 64 | [CVE-2021-3148](https://www.cve.org/CVERecord?id=CVE-2021-3148) | [saltstack/salt](https://github.com/saltstack/salt) | 77;707 | Command Injection | salt/utils/thin.py:get_tops_python | — |
| 65 | [CVE-2021-25283](https://www.cve.org/CVERecord?id=CVE-2021-25283) | [saltstack/salt](https://github.com/saltstack/salt) | 94;664,707 | code injection | salt/utils/templates.py:render_jinja_tmpl | — |
| 66 | [CVE-2019-1010259](https://www.cve.org/CVERecord?id=CVE-2019-1010259) | [saltstack/salt](https://github.com/saltstack/salt) | 89;707 | sql injection | salt/modules/mysql.py:user_chpass | SaltStack Salt 2018.3, 2019.2 is affected |
| 67 | [CVE-2024-5751](https://www.cve.org/CVERecord?id=CVE-2024-5751) | [BerriAI/litellm](https://github.com/BerriAI/litellm) | 94;664,707 | code injection | litellm/utils.py:get_secret | version v1.35.8 |
| 68 | [CVE-2024-4890](https://www.cve.org/CVERecord?id=CVE-2024-4890) | [BerriAI/litellm](https://github.com/BerriAI/litellm) | 89;707 | sql injection | litellm/proxy/utils.py:PrismaClient:get_data | The affected version is 1.27.14 |
| 69 | [CVE-2022-2054](https://www.cve.org/CVERecord?id=CVE-2022-2054) | [Nuitka/Nuitka](https://github.com/Nuitka/Nuitka) | 94;664,707 | code injection | nuitka/__main__.py:main; nuitka/build/SconsCaching.py:checkCachingSuccess; nuitka/nodes/NodeBases.py:fromXML; nuitka/plugins/PluginBase.py:NuitkaPluginBase.queryRuntimeInformationMultiple | — |
| 70 | [CVE-2024-25722](https://www.cve.org/CVERecord?id=CVE-2024-25722) | [netease-youdao/QAnything](https://github.com/netease-youdao/QAnything) | 89;707 | sql injection | qanything_kernel/connector/database/mysql/mysql_client.py:KnowledgeBaseManager.check_kb_exist; qanything_kernel/connector/database/mysql/mysql_client.py:KnowledgeBaseManager.check_file_exist_by_name; qanything_kernel/connector/database/mysql/mysql_client.py:KnowledgeBaseManager.get_knowledge_base_name; qanything_kernel/connector/database/mysql/mysql_client.py:KnowledgeBaseManager.delete_knowledge_base | — |
| 71 | [CVE-2021-39207](https://www.cve.org/CVERecord?id=CVE-2021-39207) | [facebookresearch/ParlAI](https://github.com/facebookresearch/ParlAI) | 502;664 | Deserialization | parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py:ModelChatBlueprint._get_shared_models; parlai/crowdsourcing/tasks/model_chat/model_chat_blueprint.py:ModelImageChatBlueprint._get_shared_models; parlai/chat_service/utils/config.py:parse_configuration_file | < 1.1.0  |
| 72 | [CVE-2024-32027](https://www.cve.org/CVERecord?id=CVE-2024-32027) | [bmaltais/kohya_ss](https://github.com/bmaltais/kohya_ss) | 77;707 | Command Injection | kohya_gui/finetune_gui.py:train_model | — |
| 73 | [CVE-2024-32026](https://www.cve.org/CVERecord?id=CVE-2024-32026) | [bmaltais/kohya_ss](https://github.com/bmaltais/kohya_ss) | 77;707 | Command Injection | kohya_gui/git_caption_gui.py:caption_images | — |
| 74 | [CVE-2024-32025](https://www.cve.org/CVERecord?id=CVE-2024-32025) | [bmaltais/kohya_ss](https://github.com/bmaltais/kohya_ss) | 77;707 | Command Injection | kohya_gui/group_images_gui.py:group_images | — |
| 75 | [CVE-2024-32024](https://www.cve.org/CVERecord?id=CVE-2024-32024) | [bmaltais/kohya_ss](https://github.com/bmaltais/kohya_ss) | 22;664 | path traversal | kohya_gui/common_gui.py:add_pre_postfix | — |
| 76 | [CVE-2024-32023](https://www.cve.org/CVERecord?id=CVE-2024-32023) | [bmaltais/kohya_ss](https://github.com/bmaltais/kohya_ss) | 22;664 | path traversal | kohya_gui/common_gui.py:find_replace | — |
| 77 | [CVE-2018-1000559](https://www.cve.org/CVERecord?id=CVE-2018-1000559) | [qutebrowser/qutebrowser](https://github.com/qutebrowser/qutebrowser) | 79;707 | cross-site scripting | qutebrowser/browser/qutescheme.py:history_data | — |
| 78 | [CVE-2023-38942](https://www.cve.org/CVERecord?id=CVE-2023-38942) | [PantsuDango/Dango-Translator](https://github.com/PantsuDango/Dango-Translator) | 94;664,707 | code injection | ui/settin.py:Settin.getInitConfig | — |
| 79 | [CVE-2024-27763](https://www.cve.org/CVERecord?id=CVE-2024-27763) | [XPixelGroup/BasicSR](https://github.com/XPixelGroup/BasicSR) | 77;707 | Command Injection | basicsr/utils/dist_util.py:_init_dist_slurm | — |
| 80 | [CVE-2016-10516](https://www.cve.org/CVERecord?id=CVE-2016-10516) | [pallets/werkzeug](https://github.com/pallets/werkzeug) | 79;707 | cross-site scripting | werkzeug/debug/tbtools.py:Traceback.render_full | — |
| 81 | [CVE-2018-8097](https://www.cve.org/CVERecord?id=CVE-2018-8097) | [pyeve/eve](https://github.com/pyeve/eve) | 94;664,707 | code injection | eve/io/mongo/parser.py:MongoVisitor.visit_Call | — |
| 82 | [CVE-2024-8374](https://www.cve.org/CVERecord?id=CVE-2024-8374) | [Ultimaker/Cura](https://github.com/Ultimaker/Cura) | 94;664,707 | code injection | plugins/3MFReader/ThreeMFReader.py:ThreeMFReader._convertSavitarNodeToUMNode | — |
| 83 | [CVE-2023-30605](https://www.cve.org/CVERecord?id=CVE-2023-30605) | [hhyo/Archery](https://github.com/hhyo/Archery) | 89;707 | sql injection | sql/instance.py:param_edit | — |
| 84 | [CVE-2023-30558](https://www.cve.org/CVERecord?id=CVE-2023-30558) | [hhyo/Archery](https://github.com/hhyo/Archery) | 89;707 | sql injection | sql/data_dictionary.py:table_list | — |
| 85 | [CVE-2023-30557](https://www.cve.org/CVERecord?id=CVE-2023-30557) | [hhyo/Archery](https://github.com/hhyo/Archery) | 89;707 | sql injection | sql/data_dictionary.py:table_info | — |
| 86 | [CVE-2024-41810](https://www.cve.org/CVERecord?id=CVE-2024-41810) | [twisted/twisted](https://github.com/twisted/twisted) | 79;707 | cross-site scripting | src/twisted/web/_template_util.py:redirectTo | — |
| 87 | [CVE-2022-39348](https://www.cve.org/CVERecord?id=CVE-2022-39348) | [twisted/twisted](https://github.com/twisted/twisted) | 79;707 | cross-site scripting | src/twisted/web/vhost.py:NameVirtualHost._getResourceForRequest | — |
| 88 | [CVE-2021-43775](https://www.cve.org/CVERecord?id=CVE-2021-43775) | [aimhubio/aim](https://github.com/aimhubio/aim) | 22;664 | path traversal | aim/web/api/views.py:serve_static_files | — |
| 89 | [CVE-2021-21386](https://www.cve.org/CVERecord?id=CVE-2021-21386) | [dwisiswant0/apkleaks](https://github.com/dwisiswant0/apkleaks) | 78;707 | OS Command Injection | apkleaks/apkleaks.py:APKLeaks.decompile | — |
| 90 | [CVE-2022-24710](https://www.cve.org/CVERecord?id=CVE-2022-24710) | [WeblateOrg/weblate](https://github.com/WeblateOrg/weblate) | 79;707 | cross-site scripting | weblate/trans/views/reports.py:get_credits; weblate/trans/views/reports.py:get_counts | — |
| 91 | [CVE-2020-11010](https://www.cve.org/CVERecord?id=CVE-2020-11010) | [tortoise/tortoise-orm](https://github.com/tortoise/tortoise-orm) | 89;707 | sql injection | tortoise/backends/mysql/executor.py:mysql_contains; tortoise/backends/mysql/executor.py:mysql_starts_with; tortoise/backends/mysql/executor.py:mysql_ends_with; tortoise/backends/mysql/executor.py:mysql_insensitive_contains; tortoise/backends/mysql/executor.py:mysql_insensitive_starts_with; tortoise/backends/mysql/executor.py:mysql_insensitive_ends_with; tortoise/filters.py:contains; tortoise/filters.py:starts_with; tortoise/filters.py:ends_with; tortoise/filters.py:insensitive_contains; tortoise/filters.py:insensitive_starts_with; tortoise/filters.py:insensitive_ends_with | — |
| 92 | [CVE-2023-41040](https://www.cve.org/CVERecord?id=CVE-2023-41040) | [gitpython-developers/GitPython](https://github.com/gitpython-developers/GitPython) | 22;664 | path traversal | git/refs/symbolic.py:SymbolicReference._get_ref_info_helper | — |
| 93 | [CVE-2024-41675](https://www.cve.org/CVERecord?id=CVE-2024-41675) | [ckan/ckan](https://github.com/ckan/ckan) | 79;707 | cross-site scripting | ckanext/datatablesview/blueprint.py:ajax | — |
| 94 | [CVE-2023-41334](https://www.cve.org/CVERecord?id=CVE-2023-41334) | [astropy/astropy](https://github.com/astropy/astropy) | 77;707 | Command Injection | astropy/coordinates/transformations.py:TransformGraph.to_dot_graph | — |
| 95 | [CVE-2022-21797](https://www.cve.org/CVERecord?id=CVE-2022-21797) | [joblib/joblib](https://github.com/joblib/joblib) | 94;664,707 | code injection | joblib/parallel.py:Parallel.__call__ | — |
| 96 | [CVE-2025-27519](https://www.cve.org/CVERecord?id=CVE-2025-27519) | [truefoundry/cognita](https://github.com/truefoundry/cognita) | 22;664 | path traversal | backend/server/routers/internal.py:upload_to_docker_directory | — |
| 97 | [CVE-2024-11662](https://www.cve.org/CVERecord?id=CVE-2024-11662) | [welliamcao/OpsManage](https://github.com/welliamcao/OpsManage) | 94;664,707 | code injection | apps/api/views/deploy_api.py:deploy_host_vars | — |
| 98 | [CVE-2021-43857](https://www.cve.org/CVERecord?id=CVE-2021-43857) | [Gerapy/Gerapy](https://github.com/Gerapy/Gerapy) | 78;707 | OS Command Injection | gerapy/server/core/views.py:project_configure; gerapy/server/core/views.py:project_clone; gerapy/server/core/views.py:project_parse | — |
| 99 | [CVE-2023-38941](https://www.cve.org/CVERecord?id=CVE-2023-38941) | [Ehco1996/django-sspanel](https://github.com/Ehco1996/django-sspanel) | 94;664;707 | code injection | apps/sspanel/admin_views.py:GoodsCreateView.post | — |
| 100 | [CVE-2023-50265](https://www.cve.org/CVERecord?id=CVE-2023-50265) | [morpheus65535/bazarr](https://github.com/morpheus65535/bazarr) | 22;664 | path traversal | bazarr/app/ui.py:swaggerui_static | — |
| 101 | [CVE-2023-50264](https://www.cve.org/CVERecord?id=CVE-2023-50264) | [morpheus65535/bazarr](https://github.com/morpheus65535/bazarr) | 22;664 | path traversal | bazarr/app/ui.py:backup_download | — |
| 102 | [CVE-2021-41185](https://www.cve.org/CVERecord?id=CVE-2021-41185) | [kizniche/Mycodo](https://github.com/kizniche/Mycodo) | 22;664 | path traversal | mycodo/mycodo_flask/routes_general.py:send_note_attachment; mycodo/mycodo_flask/routes_general.py:camera_img_return_path | — |
| 103 | [CVE-2018-1000070](https://www.cve.org/CVERecord?id=CVE-2018-1000070) | [Bitmessage/PyBitmessage](https://github.com/Bitmessage/PyBitmessage) | 94;664;707 | code injection | src/messagetypes/__init__.py:constructObject | — |
| 104 | [CVE-2012-4406](https://www.cve.org/CVERecord?id=CVE-2012-4406) | [openstack/swift](https://github.com/openstack/swift) | 502;664 | Deserialization | swift/common/memcached.py:MemcacheRing.get; swift/common/memcached.py:MemcacheRing.get_multi | — |
| 105 | [CVE-2024-6345](https://www.cve.org/CVERecord?id=CVE-2024-6345) | [pypa/setuptools](https://github.com/pypa/setuptools) | 77;707 | Command Injection | setuptools/package_index.py:PackageIndex._download_git; setuptools/package_index.py:PackageIndex._download_hg | — |
| 106 | [CVE-2021-25963](https://www.cve.org/CVERecord?id=CVE-2021-25963) | [shuup/shuup](https://github.com/shuup/shuup) | 79;707 | cross-site scripting | shuup/admin/utils/urls.py:AdminRegexURLPattern._get_unauth_response; shuup/core/basket/command_dispatcher.py:BasketCommandDispatcher.handle; shuup/front/checkout/_process.py:CheckoutProcess.get_current_phase; shuup/front/urls.py:_not_here_yet; shuup/xtheme/views/command.py:command_dispatch; shuup/xtheme/views/editor.py:EditorView.post; shuup/xtheme/views/extra.py:extra_view_dispatch | — |
| 107 | [CVE-2017-16667](https://www.cve.org/CVERecord?id=CVE-2017-16667) | [jupyter/nbviewer](https://github.com/jupyter/nbviewer) | 78;707 | OS Command Injection | qt4/plugins/notifyplugin.py:NotifyPlugin.on_message | — |
| 108 | [CVE-2025-27787](https://www.cve.org/CVERecord?id=CVE-2025-27787) | [IAHispano/Applio](https://github.com/IAHispano/Applio) | 22;664 | path traversal | tabs/settings/sections/restart.py:stop_train | — |
