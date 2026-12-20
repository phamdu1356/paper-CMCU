# Giải thích dataset, quy trình test và 7 nhóm lỗi

Ghi chú tự học cho đề tài: *Xây dựng công cụ phát hiện lỗ hổng bảo mật trong mã nguồn mở trên GitHub dựa trên LLM*.

---

## 1. Dataset PySASTBench

- Benchmark PySASTBench (ICSE 2026): **108 CVE thật** trong **62 repo Python mã nguồn mở**.
- Metadata gốc: `PySASTBench_RealworldDataset.csv` (108 dòng dữ liệu cộng 1 dòng tiêu đề).
  - Các cột chính: `CVE`, `CWE Type`, `Type`, `vul position` (dạng `file:hàm`), `project`, `Project Type`, `Version`.
  - 7 cột `*_reason` ghi lý do mỗi công cụ SAST bỏ sót (Bearer, DevSkim, Dlint, Bandit, Semgrep, CodeQL, Pysa).
  - Mã lý do: RC1 = thiếu rule hoặc sink; RC2 = năng lực phân tích chưa đủ; RC3 = luồng dữ liệu hoặc điều khiển phức tạp.
- Dữ liệu thô: `RealworldDataset/`, `dataset_full/`, mỗi CVE có hai snapshot nguyên repo: `*-vul` (trước vá) và `*-fix` (sau vá).
- Dữ liệu đã xử lý: `phân loại/<nhóm>/<CVE>/`

```
<CVE>/
├── chua_sua/vulnerable_excerpt.py   # hàm lỗi, cắt bằng AST
├── da_sua/fixed_excerpt.py + diff.patch
├── provenance.json                  # hash ZIP, commit, khoảng dòng, SHA-256
├── HO_SO_NGUON.md, NGUON_BO_SUNG.md
└── sources/                         # CVE, CWE, metadata dạng JSON
```

- 85/108 CVE có mã bản vá; 23 CVE còn lại chỉ có `GHI_CHU.md`.
- Chi tiết cấu trúc: `phân loại/DINH_NGHIA.md`.

| Nhóm | CWE | Số CVE |
|---|---|---|
| Path Traversal | 22 | 29 |
| XSS | 79 | 22 |
| Code Injection | 94 | 20 |
| Deserialization | 502 | 10 |
| SQL Injection | 89 | 10 |
| OS Command Injection | 78 | 9 |
| Command Injection | 77 | 8 |

CWE-77 bao quát hơn CWE-78 nên hai nhóm chồng lấn; dự án giữ nguyên nhãn theo dataset gốc.

---

## 2. Quy trình test (theo `llm_scanner/run_benchmark.py`)

1. Chạy trên 108 CVE: mã lỗi từ `chua_sua/` (kể cả `additional/*.py`), mã vá từ `da_sua/` (85 CVE).
2. Detector `analyze_snippet` / `analyze_cve_record`: AST + luồng dữ liệu + ngữ nghĩa CWE, có LLM hỗ trợ.
3. Chống rò rỉ nhãn: detector chỉ nhận chuỗi mã nguồn, không nhận đường dẫn, mã CVE, tên thư mục hay nhãn đúng.
4. Đo trên mã lỗi: recall theo từng nhóm.
5. Đo trên mã đã vá: nếu vẫn báo lỗi thì là cảnh báo giả (false positive).
6. So sánh với 7 công cụ SAST trong CSV và hợp của chúng.

Kết quả: `llm_scanner/benchmark_results.json`. Các script khác: `eval_ablation.py`, `eval_external.py`, `eval_fullrepo.py`, thư mục `baselines/`.

Ghi chú: README nói 8 công cụ SAST nhưng CSV chỉ có 7 cột `*_reason`.

---

## 3. Nhóm 1: Path Traversal (CWE-22), 29 CVE

**Ý nghĩa:** app chỉ được phép đọc/ghi file trong một thư mục. Hacker gửi đường dẫn như `../../../etc/passwd` để thoát ra ngoài.

**Hacker "can thiệp" bằng cách nào:** họ không chạm vào file. Họ chỉ gửi dữ liệu qua chỗ app cho nhập (tham số URL `?file=`, form, JSON, tên file upload, đường dẫn URL, entry trong file zip), rồi app tự mở file giúp họ.

```
GET /download?file=../../../etc/passwd
  → os.path.join(BASE, filename)   # dữ liệu hacker đi vào
  → open(path)                     # app tự mở file
  → trả nội dung về cho hacker
```

**Mã lỗi:**
```python
BASE = "/srv/app/uploads"
def read_file(filename):
    path = os.path.join(BASE, filename)   # nối thẳng đầu vào
    with open(path) as f:
        return f.read()
```
`os.path.join` bỏ qua `BASE` nếu `filename` là đường dẫn tuyệt đối. Hệ điều hành không biết "thư mục cho phép" là gì; việc giới hạn là trách nhiệm của code.

**Mã vá:**
```python
path = os.path.realpath(os.path.join(BASE, filename))
if not path.startswith(os.path.realpath(BASE) + os.sep):
    raise ValueError("Path không hợp lệ")
```

**Ví dụ thật: CVE-2017-9416 (Odoo, `tools.file_open`).** Mã lỗi chỉ `normpath(join(basedir, path))` rồi mở file. Bản vá thêm kiểm tra `name.startswith(addons_path)` trên danh sách thư mục hợp lệ, nếu không thì `raise ValueError("Unknown path")`. Hacker cần đăng nhập, và chỉ đọc được file mà tài khoản chạy Odoo có quyền đọc.

**Điều kiện để thành công:** chức năng lộ ra cho hacker, code không kiểm tra đường dẫn cuối, tài khoản chạy app có quyền đọc file đích.

**Detector:** nguồn = tham số đường dẫn từ ngoài; sink = `open(...)`; dấu hiệu bản vá = `realpath` + `startswith(thư mục gốc)` hoặc `ValueError`.

---

## 4. Nhóm 2: XSS (CWE-79), 22 CVE

**Ý nghĩa:** app đưa dữ liệu người dùng vào HTML mà không escape. Hacker chèn JavaScript; trình duyệt của **người khác** chạy nó và có thể bị đánh cắp cookie, phiên đăng nhập. Nạn nhân là người dùng khác, không phải server.

**Hacker "nhập mã" bằng cách nào:** mã chỉ là chữ, gõ vào bất kỳ ô nhập nào (bình luận, tên hiển thị, tìm kiếm, tiêu đề). Server coi nó là chuỗi thường.

### Stored XSS (lưu lại, người sau thấy)
```
1. Hacker gửi bình luận chứa <script>...</script>
2. Server LƯU nguyên chuỗi vào database (database lưu mọi chữ)
3. Người dùng B mở trang
4. Server lấy bình luận ra, ghép vào HTML mà KHÔNG escape   ← lỗi nằm ở đây
5. Trình duyệt B thấy <script> nên chạy
6. Cookie/phiên của B bị gửi về cho hacker
```

### Reflected XSS (không lưu)
Hacker tạo link `http://web.com/search?q=<script>...</script>` và lừa nạn nhân bấm. Server "phản chiếu" chuỗi `q` vào trang kết quả. Chỉ người bấm link mới bị.

**Bản lỗi:**
```python
@app.route("/search")
def search():
    q = request.args["q"]
    return f"<h1>Kết quả cho: {q}</h1>"     # ghép thẳng vào HTML
```
Server không chạy mã; nó chỉ chuyển nguyên văn chuỗi từ URL sang HTML. Trình duyệt mới là bên thực thi, và nó tin trang vì trang đến từ `web.com` thật.

**Bản đúng:**
```python
from html import escape
return f"<h1>Kết quả cho: {escape(q)}</h1>"
```
| Ký tự | Thành |
|---|---|
| `<` | `&lt;` |
| `>` | `&gt;` |
| `&` | `&amp;` |
| `"` | `&quot;` |

Trình duyệt hiện `&lt;` thành dấu `<` **để hiển thị**, không mở thẻ, nên không chạy gì.

**Thực tế:** Jinja2 và Django tự escape mặc định. Lỗi xảy ra khi lập trình viên tự ghép chuỗi HTML, tắt autoescape (`|safe`, `Markup`), hoặc quên một biến. Lớp bảo vệ thêm: header `Content-Security-Policy`, cookie `HttpOnly`.

**Link độc đến tay nạn nhân bằng cách nào:** email/tin nhắn, bài đăng trên mạng xã hội hoặc diễn đàn, link rút gọn, nút/ảnh có `href` trỏ tới link độc, mã QR. Link thật thường được mã hóa URL (`%3Cscript%3E`) nên nhìn không lộ liễu, và tên miền là web thật nên nạn nhân tin. Nạn nhân phải bấm vào link (với reflected).

**Ví dụ thật: CVE-2016-10516 (Werkzeug, `render_full`).** Trang debug escape `exception` và `exception_type` nhưng **bỏ sót** `plaintext`. Bản vá chỉ thêm `ptext = escape(self.plaintext)`. Chỉ cần thiếu một biến là có lỗ hổng.

**Detector:** nguồn = dữ liệu ngoài vào template; sink = chuỗi HTML hoặc `render`/`format`; dấu hiệu an toàn = `escape`/`html.escape`/autoescape. Mã lỗi thiếu hàm này ở một biến nào đó.

| | Path Traversal | XSS |
|---|---|---|
| Hacker nhập qua | Tham số đường dẫn | Ô nhập bất kỳ |
| Server làm sai | Mở file theo đường dẫn | Ghép chữ vào HTML không escape |
| Ai bị hại | Server | Người dùng khác |

---

## 5. Nhóm 3: Code Injection (CWE-94), 20 CVE

**Ý nghĩa:** app biến dữ liệu từ ngoài thành **mã Python rồi chạy nó** (`eval`, `exec`). Hacker gửi mã Python thay vì dữ liệu, và server chạy mã đó. Hậu quả là thực thi mã tùy ý trên server (RCE), nặng hơn XSS vì chạy ngay trên server.

**Ví dụ chung:**
```python
n = request.POST["so_luong"]
total = eval(n) * 10        # n = "__import__('os').system('lenh_doc_hai')"
```
Người dùng bình thường gửi `5`, và `eval("5")` ra 5. Hacker gửi một biểu thức Python bất kỳ, và `eval` chạy nó với quyền của server.

**Ví dụ thật: CVE-2023-38941 (django-sspanel, `GoodsCreateView.post`)**
```python
data["transfer"] = eval(data["transfer"]) * settings.GB     # lỗi: eval dữ liệu form
```
Bản vá chỉ đổi một từ:
```python
data["transfer"] = int(data["transfer"]) * settings.GB      # int() chỉ nhận số
```
Tác giả chỉ cần chuyển chuỗi thành số, nhưng dùng `eval` thay vì `int`. `int()` gặp chuỗi không phải số sẽ báo lỗi chứ không chạy gì.

**Cách vá chung:** bỏ `eval`/`exec`; dùng `int()`, `float()`, `ast.literal_eval` (chỉ nhận literal), hoặc whitelist các giá trị cho phép.

**Detector:** nguồn = dữ liệu ngoài (form, request); sink = `eval`, `exec`, `compile`; bản vá thay bằng hàm chuyển kiểu an toàn.

---

## 6. Nhóm 4: Deserialization (CWE-502), 10 CVE

**Ý nghĩa:** app nhận dữ liệu đã "đóng gói" (serialize) rồi khôi phục lại thành đối tượng. Với định dạng như `pickle`, quá trình khôi phục có thể **chạy mã** nằm trong gói. Nếu gói đến từ nguồn không tin cậy thì hacker chạy được mã tùy ý.

**Ví dụ chung:**
```python
data = request.files["model"].read()
obj = pickle.loads(data)     # gói do hacker tạo có thể chứa mã chạy ngay lúc load
```
`pickle` không chỉ lưu dữ liệu mà còn lưu "cách dựng lại đối tượng", và cách đó có thể là gọi một hàm bất kỳ. Vì vậy `pickle.loads` dữ liệu lạ tương đương `eval`.

**Ví dụ thật: CVE-2017-10803 (Odoo, module Database Anonymization, `anonymize_database`).** Mô tả CNA: dùng `unpickle` khiến người dùng có quyền cao thực thi được mã Python tùy ý. Hàm lỗi ghi dữ liệu ẩn danh ra file `.pickle` bằng `pickle.dump`, và phía khôi phục đọc lại bằng `pickle`.

> Lưu ý: diff trong `da_sua/` của CVE này chỉ là thay đổi nhỏ (`pickle.dump(data, fn, pickle.HIGHEST_PROTOCOL)` thành `protocol=-1`), không thể hiện trọn bản vá bảo mật. Lỗi cốt lõi là **dùng pickle cho dữ liệu có thể bị can thiệp**. Cần đọc `HO_SO_NGUON.md` và `NGUON_BO_SUNG.md` của CVE này để biết bản vá upstream.

**Cách vá chung:** không `pickle.loads` dữ liệu không tin cậy; dùng định dạng thuần dữ liệu như JSON; với YAML dùng `yaml.safe_load`; hoặc ký/xác thực gói (HMAC) trước khi load.

**Detector:** nguồn = file/dữ liệu từ ngoài; sink = `pickle.load(s)`, `yaml.load`, `marshal`, `torch.load`; dấu hiệu vá = đổi sang JSON, `safe_load`, hoặc `weights_only=True`.

---

## 7. Nhóm 5: SQL Injection (CWE-89), 10 CVE

**Ý nghĩa:** đầu vào người dùng được ghép vào câu lệnh SQL, và hacker làm đổi **ý nghĩa** của câu lệnh (đọc, sửa hoặc xóa dữ liệu ngoài ý muốn).

**Ví dụ chung:**
```python
sql = "SELECT * FROM users WHERE name = '" + name + "'"
# name = "x' OR '1'='1"  →  WHERE name = 'x' OR '1'='1'   (luôn đúng, lấy hết user)
```
Dấu nháy trong đầu vào đóng chuỗi sớm, phần còn lại thành lệnh SQL.

**Ví dụ thật: CVE-2020-11010 (Tortoise ORM, `mysql_contains`)**
```python
def mysql_contains(field, value):
    return functions.Cast(field, SqlTypes.CHAR).like(f"%{value}%")   # value đưa thẳng vào LIKE
```
Bản vá:
```python
return Like(functions.Cast(field, SqlTypes.CHAR),
            StrWrapper(f"%{escape_like(value)}%"), escape="")        # escape ký tự đặc biệt của LIKE
```
Hàm này rất ngắn (2 dòng) nhưng đủ gây lỗi. Bản vá thêm `escape_like(value)` để vô hiệu hóa ký tự đặc biệt.

**Cách vá chung:** dùng câu lệnh tham số hóa (`cursor.execute("... WHERE name = %s", (name,))`) hoặc ORM; không nối chuỗi vào SQL; escape khi phải ghép (như `LIKE`).

**Detector:** nguồn = đầu vào ngoài; sink = `execute`, `raw`, ghép chuỗi SQL; dấu hiệu an toàn = tham số hóa, `escape`.

---

## 8. Nhóm 6: OS Command Injection (CWE-78), 9 CVE

**Ý nghĩa:** app dựng một **lệnh hệ điều hành** (shell) từ đầu vào, và hacker chèn ký tự đặc biệt (`;`, `&&`, `|`, backtick) để chạy thêm lệnh khác.

**Ví dụ chung:**
```python
os.system("ping " + host)      # host = "8.8.8.8; lenh_khac"  → chạy cả lệnh_khac
```

**Ví dụ thật: CVE-2021-31607 (SaltStack Salt, module snapper, `_is_text_file`)**
```python
type_of_file = os.popen("file -bi {0}".format(filename), "r").read()   # filename ghép vào lệnh shell
```
Bản vá:
```python
type_of_file = subprocess.run(["file", "-bi", filename],
                              check=False, stdout=subprocess.PIPE,
                              universal_newlines=True).stdout           # truyền dạng danh sách, không qua shell
```
`filename` ở đây là tên file bị hacker tạo. Với mô tả CNA: cần tạo file có tên đặc biệt được snapper sao lưu, rồi master gọi `snapper.diff`, dẫn tới leo thang đặc quyền cục bộ.

**Cách vá chung:** dùng `subprocess.run([lệnh, đối số...])` với `shell=False` (mặc định); không ghép chuỗi vào lệnh; nếu bắt buộc phải qua shell thì dùng `shlex.quote`.

**Detector:** nguồn = đầu vào ngoài (tên file, tham số); sink = `os.system`, `os.popen`, `subprocess(..., shell=True)`; dấu hiệu vá = đối số dạng danh sách, bỏ `shell=True`.

---

## 9. Nhóm 7: Command Injection (CWE-77), 8 CVE

**Ý nghĩa:** cùng ý tưởng với nhóm 6 nhưng tổng quát hơn: chuỗi lệnh được gửi tới **một thành phần khác** (không nhất thiết là shell hệ điều hành), và đầu vào làm đổi lệnh đó. Trong dataset hai nhóm chồng lấn, và nhãn giữ theo dataset gốc.

**Ví dụ thật: CVE-2024-32025 (Kohya_ss, `group_images`)**
```python
run_cmd  = rf'"{PYTHON}" "{scriptdir}/tools/group_images.py"'
run_cmd += f' "{input_folder}"'          # đầu vào từ giao diện web
run_cmd += f' "{output_folder}"'
...
subprocess.run(run_cmd, shell=True, env=env)    # chạy cả chuỗi qua shell
```
Bản vá:
```python
subprocess.run(run_cmd, env=env)         # bỏ shell=True
```
`input_folder` đi vào chuỗi lệnh rồi được shell phân tích. Hacker đặt dấu nháy và `;` trong tên thư mục để chèn lệnh. Đây là app GUI cho huấn luyện Stable Diffusion, tức người dùng nhập từ giao diện web.

> Lưu ý: bản vá trong diff chỉ bỏ `shell=True`. Dù vậy `run_cmd` vẫn là một chuỗi, nên trên Linux `subprocess.run(chuỗi)` không `shell=True` thường cần danh sách đối số; cần đọc thêm commit upstream để biết bản vá đầy đủ. Đây là điều tôi chưa kiểm tra.

**Cách vá chung:** giống nhóm 6: tách lệnh thành danh sách đối số, `shell=False`, kiểm tra đầu vào.

**Detector:** như nhóm 6; sink nổi bật là `subprocess.run(..., shell=True)` với chuỗi chứa biến.

---

## 10. Bảng so sánh 7 nhóm

| # | Nhóm | CWE | Cái bị lợi dụng | Sink điển hình | Ai chịu hại |
|---|---|---|---|---|---|
| 1 | Path Traversal | 22 | Đường dẫn file | `open(...)` | Server (lộ file) |
| 2 | XSS | 79 | HTML | Template/chuỗi HTML | Người dùng khác |
| 3 | Code Injection | 94 | Mã Python | `eval`, `exec` | Server (RCE) |
| 4 | Deserialization | 502 | Dữ liệu đóng gói | `pickle.loads`, `yaml.load` | Server (RCE) |
| 5 | SQL Injection | 89 | Câu SQL | `execute(chuỗi nối)` | Database |
| 6 | OS Command Injection | 78 | Lệnh shell | `os.system`, `os.popen` | Server (RCE) |
| 7 | Command Injection | 77 | Lệnh gửi thành phần khác | `subprocess(shell=True)` | Server |

**Điểm chung của cả 7 nhóm:** dữ liệu từ ngoài (source) đi tới một hàm nguy hiểm (sink) mà không được kiểm tra, escape hoặc tham số hóa. Bản vá thường chỉ thêm đúng bước làm sạch còn thiếu hoặc đổi sang hàm an toàn. Đây là mẫu mà detector LLM của đề tài cần nhận ra.

Các ví dụ thật 3 đến 7 được lấy từ `phân loại/<nhóm>/<CVE>/chua_sua/` và `da_sua/diff.patch`. Phần giải thích cơ chế là diễn giải của tôi, chưa kiểm chứng bằng PoC.

---

## 6. Ghi chú trạng thái

- Phiên chat khác (`45b8aef7`) đã chạy `gpt-oss-20b` trên Colab A100 cho notebook `PySASTBench_LLM_Test.ipynb`, nhưng lần chạy thử 10 CVE bị treo, chưa có kết quả. Session Colab `pysast-test` đã hết hạn, cần tạo lại.
- `PySASTBench_dataset.md` và `FAIR_EVALUATION.md` được nhắc trong thư mục nhưng hiện không có trên đĩa.
