# Đánh giá công bằng LLMScanner (kiểm toán rò rỉ / over-fitting)

## Phát hiện
`llm_scanner/detector.py` là bộ luật AST/regex viết tay (chưa gọi LLM; chế độ `llm_api` chưa từng chạy) và chứa nhiều
định danh chỉ xuất hiện trong 1–2 CVE của chính tập 108 (ví dụ `_eval_no_call`, `parseBool`, `XComDecoder`,
`TransfoXLTokenizer`, `_check_ref_name_valid`, `get_auth_signup_qcontext`, `django_date_extract`, `encodeArgument`,
`explain_query_prefix`, `_is_server_fn`). Đây là tinh chỉnh theo từng ca (test-set tuning), nên con số 100% recall /
1,20% FPR trong `BENCHMARK_2026_BASELINES.md` **không phản ánh khả năng tổng quát hoá**.

## Ablation (`llm_scanner/eval_ablation.py`)
Vô hiệu hoá ~55 định danh đặc thù ca (danh sách trong script), chạy lại toàn bộ benchmark:

| Chỉ số | Gốc | Sau ablation |
|---|---:|---:|
| Binary recall (108) | 100,00% | 88,89% (96/108) |
| Exact type recall | — | 87,04% |
| Precision (85 bản vá) | 99,08% | 91,43% |
| F1 | 99,54% | 90,14% |
| Fixed FPR (83 tệp) | 1,20% | 10,84% (9/83) |

Kết quả thô: `llm_scanner/benchmark_results_ablated.json`. Yếu nhất: SQL injection (60%), Command Injection (75%).

## Hạn chế còn lại
Ablation chỉ là cận trên của hiệu năng thật: các luật "chung" khác cũng được chỉnh theo 108 ca. Cần tập kiểm thử độc lập
(CVE Python mới, repo không thuộc 62 repo này) hoặc chạy LLM thật (`llm_api` / VulInstruct, cần API key) để có số liệu
đưa vào bài báo.
