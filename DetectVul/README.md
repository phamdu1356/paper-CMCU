# Bài 2 — DetectVul (FGCS 163, 2025, Q1)

**DetectVul: A statement-level code vulnerability detection for Python** — Hoai-Chau Tran, Anh-Duy Tran, Kim-Hung Le.
*Future Generation Computer Systems*, vol. 163, 2025. DOI: [10.1016/j.future.2024.107504](https://doi.org/10.1016/j.future.2024.107504)

- **Câu hỏi nghiên cứu:** thay thế các mô hình GNN (chính xác nhưng chậm, phải dựng đồ thị CFG) bằng gì cho Python?
- **Phương pháp:** kiến trúc BERT dùng self-attention trực tiếp trên chuỗi câu lệnh của một hàm, gán nhãn lỗ hổng cho **từng câu lệnh**.
- **Dữ liệu tác giả:** [DetectVul/Vudenc](https://huggingface.co/datasets/DetectVul/Vudenc) (12.672 / 3.169 hàm, 7 loại lỗ hổng) và [DetectVul/CVEFixes](https://huggingface.co/datasets/DetectVul/CVEFixes) (4.584 / 1.146 hàm, 5 loại).
- **Kết quả bài báo:** F1 tốt nhất **74,47%**, cao hơn GCN tốt nhất 25,45% và GAT tốt nhất 18,05%.
- **Code gốc:** https://github.com/hchautran/DetectVul (tác giả ghi "still undergoing refactoring").

## Tái hiện

[run_detectvul.py](run_detectvul.py) giữ nguyên kiến trúc trong `be/DetectBERT.py` của tác giả:

| Thành phần | Cấu hình |
| :--- | :--- |
| Mã hoá câu lệnh | `sentence-transformers/all-mpnet-base-v2` (fine-tune cùng), thêm token `VAR_0..299`, `FUNC_0..99`, `CLASS_0..99`, che các token này, lấy CLS, `max_length=128` |
| Bộ phân loại | `BertModel` 3 lớp, 12 head, đầu vào là chuỗi embedding câu lệnh |
| Huấn luyện | CrossEntropy trọng số lớp `balanced`, AdamW `lr=1e-5`, 1 hàm/bước, tích luỹ gradient 4, bf16 |
| Đánh giá (giao thức gốc) | Chỉ các hàm test có ≥1 câu lệnh lỗi, F1 macro đa lớp trên mọi câu lệnh |

Khác biệt so với code gốc (để đánh giá công bằng):
1. Code gốc dùng **tập test làm validation** (`self.valid_ds = ds['test']`) → ở đây tách 10% train làm validation để chọn epoch, rồi mới đo trên test.
2. `fit()` gốc lỗi (unpack dict trả về từ `run_test`) → viết lại vòng lặp huấn luyện.
3. Báo cáo thêm 2 chỉ số: nhị phân mức câu lệnh trên **mọi** hàm test, và nhị phân mức hàm.

### Cách chạy (Colab CLI, từ máy)

```bash
colab new -s dv --gpu L4                      # hoặc A100
./colab_job.sh start dv DetectVul/run_detectvul.py cvefixes --dataset cvefixes --epochs 20 --out /content/out
./colab_job.sh start dv DetectVul/run_detectvul.py vudenc   --dataset vudenc   --epochs 10 --out /content/out
./colab_job.sh tail  dv cvefixes
./colab_job.sh fetch dv /content/out/results_cvefixes.json DetectVul/results/results_cvefixes.json
colab stop -s dv
```

Chạy thử nhanh: thêm `--limit 200 --epochs 1`.

## Kết quả (Google Colab, NVIDIA L4, 20/12/2026)

Chọn epoch tốt nhất theo validation (10% train), đo trên tập test của tác giả. File gốc: [results/](results/).

| Chỉ số (tập test) | CVEFixes (20 epoch, chọn epoch 10) | Vudenc (10 epoch, chọn epoch 10) | Bài báo |
| :--- | ---: | ---: | ---: |
| **Macro-F1 mức câu lệnh** (giao thức gốc) | **72,05%** (P 72,4 / R 72,8) | **55,28%** (P 48,1 / R 72,2) | **74,47%** (tốt nhất) |
| F1 nhị phân mức câu lệnh, mọi hàm | 61,24% | 43,44% | — |
| F1 nhị phân mức hàm | 68,18% (Acc 95,1%) | 74,82% (Acc 90,3%) | — |
| Thời gian huấn luyện | 104 phút | 146 phút | — |

Nhận xét:
- **CVEFixes tái hiện sát bài báo** (72,05% so với 74,47%, chênh 2,4 điểm), dù chỉ 20 epoch (gốc: tới 100) và chọn epoch bằng validation thay vì test.
- **Vudenc thấp hơn** (55,28%): mới chạy 10 epoch và F1 validation vẫn đang tăng (0,46 → 0,57); cần chạy dài hơn.
- Nếu chọn epoch theo test như code gốc, CVEFixes sẽ cao hơn — chênh lệch giữa "best" và "last" epoch (72,05% vs 65,95%) cho thấy kết quả dao động mạnh giữa các epoch, nên cách chọn epoch ảnh hưởng đáng kể tới con số báo cáo.
- Bài báo chỉ công bố F1 tốt nhất 74,47%; không rõ con số này thuộc tập dữ liệu nào (README HuggingFace của tác giả không ghi).
