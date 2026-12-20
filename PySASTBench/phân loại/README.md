# Định nghĩa 7 nhóm lỗi CVE / Definitions of seven vulnerability groups

> **Đề tài chính:** Xây dựng công cụ phát hiện lỗ hổng bảo mật trong các mã nguồn mở trên GitHub dựa trên mô hình ngôn ngữ lớn (xem [../README.md](../README.md)).

Cấu trúc thư mục từng CVE (`chua_sua/`, `da_sua/`, `provenance.json`): [DINH_NGHIA.md](DINH_NGHIA.md).

Bản tiếng Anh dưới đây là diễn giải từ phần Description của MITRE CWE, không phải trích dẫn nguyên văn. Bản tiếng Việt là bản dịch của phần diễn giải tiếng Anh do tài liệu này biên soạn, không phải bản dịch chính thức của MITRE.

Nguồn định nghĩa: MITRE Common Weakness Enumeration (CWE). Ngày truy cập: 01/11/2026. Các mã CWE dưới đây dùng để tham chiếu định nghĩa nhóm lỗi, không thay thế việc xác minh CWE của từng CVE.

## Path Traversal — Truy cập vượt thư mục

**English:** Path traversal occurs when externally supplied path data is insufficiently constrained, allowing a file or directory reference to escape its intended parent directory.

**Tiếng Việt:** Lỗi truy cập vượt thư mục xảy ra khi dữ liệu đường dẫn từ bên ngoài không được giới hạn đầy đủ, khiến tham chiếu đến tệp hoặc thư mục vượt ra ngoài thư mục cha được phép.

Nguồn: [MITRE CWE-22](https://cwe.mitre.org/data/definitions/22.html). Chi tiết: [path_traversal/README.md](path_traversal/README.md).

## Cross-Site Scripting (XSS) — Chèn mã kịch bản vào trang web

**English:** XSS arises when an application includes user-controlled input in web content delivered to other users without adequately making that input safe for its output context.

**Tiếng Việt:** XSS xảy ra khi ứng dụng đưa đầu vào do người dùng kiểm soát vào nội dung web gửi cho người dùng khác mà không xử lý đầy đủ để đầu vào an toàn trong ngữ cảnh xuất dữ liệu đó.

Nguồn: [MITRE CWE-79](https://cwe.mitre.org/data/definitions/79.html). Chi tiết: [cross-site_scripting/README.md](cross-site_scripting/README.md).

## Code Injection — Chèn mã chương trình

**English:** Code injection occurs when software builds executable code from externally influenced data without adequately preventing that data from changing the generated code’s syntax or behavior.

**Tiếng Việt:** Lỗi chèn mã chương trình xảy ra khi phần mềm tạo mã có thể thực thi từ dữ liệu chịu tác động bên ngoài mà không ngăn chặn đầy đủ việc dữ liệu đó làm thay đổi cú pháp hoặc hành vi của mã được tạo.

Nguồn: [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html). Chi tiết: [code_injection/README.md](code_injection/README.md).

## Deserialization of Untrusted Data — Giải tuần tự hóa dữ liệu không đáng tin cậy

**English:** Unsafe deserialization occurs when software reconstructs data or objects from an untrusted serialized representation without adequate assurance that the reconstructed result is valid.

**Tiếng Việt:** Lỗi giải tuần tự hóa không an toàn xảy ra khi phần mềm khôi phục dữ liệu hoặc đối tượng từ dạng tuần tự hóa không đáng tin cậy mà không bảo đảm đầy đủ rằng kết quả khôi phục là hợp lệ.

Nguồn: [MITRE CWE-502](https://cwe.mitre.org/data/definitions/502.html). Chi tiết: [Deserialization/README.md](Deserialization/README.md).

## SQL Injection — Chèn lệnh SQL

**English:** SQL injection occurs when external input contributes to an SQL statement and insufficient handling of SQL-significant elements lets that input change the statement rather than remain ordinary data.

**Tiếng Việt:** Lỗi chèn lệnh SQL xảy ra khi đầu vào bên ngoài được dùng để tạo câu lệnh SQL và việc xử lý không đầy đủ các thành phần có ý nghĩa trong cú pháp SQL khiến đầu vào làm thay đổi câu lệnh thay vì chỉ được coi là dữ liệu thông thường.

Nguồn: [MITRE CWE-89](https://cwe.mitre.org/data/definitions/89.html). Chi tiết: [sql_injection/README.md](sql_injection/README.md).

## OS Command Injection — Chèn lệnh hệ điều hành

**English:** OS command injection occurs when externally influenced data is used to build an operating-system command and inadequately handled special elements can alter the command that will be executed.

**Tiếng Việt:** Lỗi chèn lệnh hệ điều hành xảy ra khi dữ liệu chịu tác động bên ngoài được dùng để tạo lệnh hệ điều hành và các thành phần đặc biệt không được xử lý đầy đủ có thể làm thay đổi lệnh sẽ được thực thi.

Nguồn: [MITRE CWE-78](https://cwe.mitre.org/data/definitions/78.html). Chi tiết: [OS_Command_Injection/README.md](OS_Command_Injection/README.md).

## Command Injection — Chèn lệnh

**English:** Command injection occurs when software forms a command from external input without adequately preventing special elements in that input from changing the intended command sent to another component.

**Tiếng Việt:** Lỗi chèn lệnh xảy ra khi phần mềm tạo lệnh từ đầu vào bên ngoài mà không ngăn chặn đầy đủ các thành phần đặc biệt trong đầu vào làm thay đổi lệnh dự kiến được gửi tới thành phần khác.

Nguồn: [MITRE CWE-77](https://cwe.mitre.org/data/definitions/77.html). Chi tiết: [Command_Injection/README.md](Command_Injection/README.md).

## Lưu ý về cách phân nhóm

- Deserialization ở đây chỉ việc giải tuần tự hóa không an toàn đối với dữ liệu không đáng tin cậy, không phải mọi thao tác giải tuần tự hóa.
- Command Injection (CWE-77) bao quát hơn OS Command Injection (CWE-78); hai nhãn được giữ theo dataset và có thể chồng lấn. Nguồn: [MITRE CWE-77](https://cwe.mitre.org/data/definitions/77.html).
