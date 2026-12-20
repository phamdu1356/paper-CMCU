# paper-CMCU — Phát hiện lỗ hổng bảo mật trong mã nguồn Python bằng mô hình ngôn ngữ

Repo gồm 2 bài, mỗi bài một thư mục độc lập (hướng dẫn, script, kết quả riêng):

| # | Thư mục | Bài báo | Nội dung trong repo |
| :-: | :--- | :--- | :--- |
| 1 | [PySASTBench/](PySASTBench/) | *An Empirical Study on SAST Tools for Python* — Liu et al., **ICSE 2026** | Tái hiện benchmark 108 CVE thực tế với 6–8 công cụ SAST; LLMScanner; baseline cheetah, VulInstruct, GPT-OSS |
| 2 | [DetectVul/](DetectVul/) | *DetectVul: A statement-level code vulnerability detection for Python* — Tran et al., **FGCS 163 (2025)**, Q1 | Tái hiện trên Google Colab (Colab CLI), dữ liệu Vudenc + CVEFixes của tác giả |

## Kết quả chính

| Bài | Kết quả tái hiện | Bài báo |
| :--- | :--- | :--- |
| PySASTBench | Semgrep 52/108 (48,1%), hợp 6 SAST 80/108 (74,1%) — khớp paper | Semgrep 52, Union 80 |
| DetectVul | Macro-F1 mức câu lệnh: CVEFixes **72,05%**, Vudenc 55,28% (10 epoch) | 74,47% |

## Chạy trên Google Colab từ máy (Colab CLI)

```bash
uv tool install google-colab-cli          # hoặc: pip install google-colab-cli
colab new -s job --gpu A100               # cấp VM GPU (A100 / H100 / L4 / T4)
./colab_job.sh start job DetectVul/run_detectvul.py cvefixes --dataset cvefixes --epochs 20 --out /content/out
./colab_job.sh tail  job cvefixes         # xem log
./colab_job.sh fetch job /content/out/results_cvefixes.json DetectVul/results/results_cvefixes.json
colab stop -s job                         # nhớ dừng VM để không tốn compute unit
```

`colab_job.sh` upload script lên VM, chạy nền bằng `nohup` (không bị ngắt khi mất kết nối), xem log và tải kết quả.
Lệnh cụ thể cho từng bài nằm trong README của thư mục tương ứng.
