# Bài 2 — DetectVul (FGCS 163, 2025, Q1)

**DetectVul: A statement-level code vulnerability detection for Python** — Hoai-Chau Tran, Anh-Duy Tran, Kim-Hung Le.
*Future Generation Computer Systems*, vol. 163, 2025. DOI: [10.1016/j.future.2024.107504](https://doi.org/10.1016/j.future.2024.107504)

- **Câu hỏi nghiên cứu:** thay thế các mô hình GNN (chính xác nhưng chậm, phải dựng đồ thị CFG) bằng gì cho Python?
- **Phương pháp:** kiến trúc BERT dùng self-attention trực tiếp trên chuỗi câu lệnh của một hàm, gán nhãn lỗ hổng cho **từng câu lệnh**.
- **Dữ liệu tác giả:** [DetectVul/Vudenc](https://huggingface.co/datasets/DetectVul/Vudenc) (12.672 / 3.169 hàm, 7 loại lỗ hổng) và [DetectVul/CVEFixes](https://huggingface.co/datasets/DetectVul/CVEFixes) (4.584 / 1.146 hàm, 5 loại).
- **Kết quả bài báo:** F1 tốt nhất **74,47%**, cao hơn GCN tốt nhất 25,45% và GAT tốt nhất 18,05%.
- **Mô hình tác giả đã train sẵn** (HuggingFace [DetectVul/DetectVul](https://huggingface.co/DetectVul/DetectVul)):
  - CVEFixes: https://huggingface.co/DetectVul/DetectVul/tree/main/models/mpnet_cvefixes_w_masked
  - Vudenc: https://huggingface.co/DetectVul/DetectVul/tree/main/models/mpnet_vudenc_w_masked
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

## Chạy lại (22/12/2026)

Chạy lại CVEFixes trên Colab L4 với cùng cấu hình (20 epoch, lr 1e-5, tích luỹ gradient 4, seed mặc định 42 của script). File gốc: [results_rerun_cvefixes.json](results/results_rerun_cvefixes.json), [log](results/log_rerun_cvefixes.txt).

| Chỉ số (tập test) | Lần 1: chọn epoch 10 | Lần 1: epoch 20 | Chạy lại: chọn epoch 6 | Chạy lại: epoch 20 |
| :--- | ---: | ---: | ---: | ---: |
| **Macro-F1 mức câu lệnh** (giao thức gốc) | **72,05%** | 65,95% | **65,18%** | 69,09% |
| F1 nhị phân mức câu lệnh, mọi hàm | 61,24% | 46,12% | 45,48% | 61,89% |
| F1 nhị phân mức hàm | 68,18% | 61,00% | 59,70% | 71,25% |
| Thời gian huấn luyện (20 epoch) | 104 phút | 104 phút | 109 phút | 109 phút |

Nhận xét:
- Lần chạy lại chọn epoch 6 theo validation (macro-F1 valid 73,55%), nhưng macro-F1 test chỉ 65,18%, thấp hơn lần 1 gần 7 điểm. Epoch 10 (epoch được chọn ở lần 1) đạt 73,42% trên validation của lần chạy lại, gần như hoà với epoch 6, nên validation không phân biệt được hai epoch này.
- Cùng cấu hình nhưng kết quả không tái lập: epoch 1 gần như trùng nhau (valid 32,70%), từ epoch 2 hai lần chạy tách ra. Epoch 6 có valid 65,25% ở lần 1 và 73,55% ở lần chạy lại. Nguyên nhân chưa xác định (có thể do tính không xác định của GPU/bf16, chưa kiểm chứng).
- Valid macro-F1 của lần chạy lại dao động từ 64% đến 74% sau epoch 4 (epoch 6: 73,55%; epoch 14: 64,51%; epoch 20: 68,65%), không có đỉnh ổn định. Vì vậy 72,05% của lần 1 nên hiểu là một lần chạy trong dải dao động, không phải kết quả ổn định.

Kiểm tra ngoài miền (mô hình huấn luyện trên CVEFixes, không huấn luyện lại):
- PySASTBench (108 CVE, 83 bản vá): phát hiện 18/108, báo nhầm 21/83 bản vá, F1 24,5%, AUC 0,456 (khoảng tin cậy 95% chứa 0,5).
- PyCVE-2026 (118 CVE): phát hiện 17/118, báo nhầm 22/118, F1 21,7%, AUC 0,461 (khoảng tin cậy 95% nằm dưới 0,5).

## Trọng số tác giả công bố (22/12/2026)

Tác giả đã đưa lên HuggingFace hai mô hình train sẵn ([link ở đầu trang](https://huggingface.co/DetectVul/DetectVul), snapshot `1a3f7a6`). [eval_published.py](eval_published.py) chấm chúng bằng đúng hàm đánh giá ở trên (fp32, không train lại). File gốc: [results_published.json](results/results_published.json).

| Chỉ số (tập test) | CVEFixes, trọng số tác giả | CVEFixes, tự train (2 lần) | Vudenc, trọng số tác giả | Vudenc, tự train (2 lần) | Bài báo |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Macro-F1 mức câu lệnh** (giao thức gốc) | **75,20%** (P 78,5 / R 72,6) | 72,05% / 65,18% | **62,83%** (P 56,5 / R 74,0) | 55,28% / 58,70% | 74,47% |
| F1 nhị phân mức câu lệnh, mọi hàm | 71,57% | 61,24% / 45,48% | 54,14% | 43,44% / 47,94% | — |
| F1 nhị phân mức hàm | 77,03% | 68,18% / 59,70% | 80,42% | 74,82% / 75,70% | — |

Nhận xét:
- Trọng số CVEFixes cho kết quả sát con số 74,47% của bài báo (75,20%), trọng số Vudenc thì không (62,83%). Vì vậy 74,47% nhiều khả năng là kết quả trên CVEFixes; bài báo không ghi rõ nên đây là suy luận.
- **Mô hình công bố có 6 lớp**, không phải 3 lớp như đoạn chạy mẫu trong code gốc (`num_layers=3`) mà bản tự train đã theo. Đây là một khác biệt có thể giải thích phần chênh lệch; lần train lại với `--layers 6` đã dừng giữa chừng nên chưa kiểm chứng.
- Chưa loại trừ được việc test của bộ dữ liệu hiện tại (đăng 2024) trùng một phần với dữ liệu train của trọng số (2023). F1 mức hàm trên train là 98,4% (CVEFixes) và 99,1% (Vudenc), cao hơn hẳn trên test, nên phần lớn test có vẻ không nằm trong dữ liệu train của họ. Code gốc chọn mô hình theo test, nên con số test vẫn có thể lạc quan.

## Chấm trên PySASTBench và PyCVE-2026 (22/12/2026)

Một mẫu bị coi là "lỗi" khi có ít nhất 1 câu lệnh bị báo. Chạy lại bảng: `python compare_models.py`; tập tổng hợp được chuyển bằng [convert_synthetic.py](convert_synthetic.py) (120 cặp, 6 nhóm CWE).

| Mô hình | Tổng hợp: lỗi / báo nhầm bản vá / AUC | 108 CVE thực tế: lỗi / báo nhầm / AUC | PyCVE-2026: lỗi / báo nhầm / AUC |
| :--- | ---: | ---: | ---: |
| CVEFixes, trọng số tác giả | 44/120 · 47/120 · 0,455 | 9/108 · 8/83 · 0,473 | 3/118 · 7/118 · 0,445 |
| Vudenc, trọng số tác giả | 87/120 · 91/120 · 0,515 | 23/108 · 22/83 · 0,471 | 35/118 · 34/118 · 0,487 |
| *Bandit (đối chiếu, tập tổng hợp)* | *111/120 · 79/120* | | |
| *Semgrep (đối chiếu, tập tổng hợp)* | *99/120 · 46/120* | | |

- Cả hai mô hình của tác giả đều không phân biệt được code lỗi với bản đã vá: tỷ lệ báo trên bản vá xấp xỉ trên bản lỗi, dù bản CVEFixes đạt 75,20% trên test của họ.
- Bảng chỉ gồm trọng số tác giả công bố. Mô hình tự train đúng 6 lớp đã dừng sau vài epoch, chưa hoàn thành nên không đưa vào.
- Hạn chế: đây là cách chấm theo cả file/trích đoạn, nên một cảnh báo ở hàm không liên quan cũng tính là "lỗi". Các mô hình chỉ học 5 đến 7 loại lỗ hổng, không phủ hết mọi nhóm CWE trong hai bộ.

## Đánh giá: vì sao điểm cao trên test nhưng không phân biệt được CVE thật

Không có dấu hiệu kết quả của tác giả bị làm giả: trọng số họ công bố cho 75,20%, sát con số trong bài báo. Vấn đề nằm ở cách đánh giá.

1. **Test trùng một phần với train** ([check_overlap.py](check_overlap.py), so khớp y nguyên, bỏ khoảng trắng). Chưa chấm lại sau khi bỏ phần trùng nên chưa biết F1 bị đẩy lên bao nhiêu.

| Bộ dữ liệu | Hàm lỗi trong test trùng train | Hàm an toàn trong test trùng train |
| :--- | ---: | ---: |
| CVEFixes | 14/86 (16,3%) | 311/1.060 (29,3%) |
| Vudenc | 222/561 (39,6%) | 1.362/2.608 (52,2%) |

2. **Chỉ số chính chỉ tính trên hàm chắc chắn có lỗi**, nên không đo khả năng tìm hàm lỗi giữa nhiều hàm an toàn.
3. **Mô hình hầu như trả lời giống nhau trước và sau khi vá** (trọng số tác giả):

| Bộ / mô hình | Số cặp | Im lặng cả hai | Báo cả hai | Chỉ báo bản lỗi (đúng) | Chỉ báo bản vá (ngược) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| PySASTBench thực tế / CVEFixes | 83 | 74 | 7 | 1 | 1 |
| PySASTBench thực tế / Vudenc | 83 | 58 | 15 | 3 | 7 |
| PyCVE-2026 / CVEFixes | 118 | 111 | 3 | 0 | 4 |
| PyCVE-2026 / Vudenc | 118 | 76 | 27 | 8 | 7 |
| Tổng hợp / CVEFixes | 120 | 70 | 41 | 3 | 6 |
| Tổng hợp / Vudenc | 120 | 18 | 76 | 11 | 15 |

**Kết luận:** các kết quả này phù hợp với việc DetectVul học đặc trưng bề mặt của mã hay dính lỗi trong bộ dữ liệu gốc, nhưng không phân biệt được mã có lỗ hổng với mã đã vá trên CVE thực tế. Không nên dùng để kết luận tự động hoặc kiểm tra bản vá; vẫn dùng được làm mốc so sánh.
