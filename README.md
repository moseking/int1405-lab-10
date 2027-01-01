# INT1405 · Chương 10 — Secure Group Multicast & ABAC Policy Simulator

[Bài tập lý thuyết](BTLec10/Lect10_BTLyThuyet.docx) · [Mã nguồn](BTLec10/Lab10/) · [Lab Report](BTLec10/reports/Lecture10_Lab_Report.docx) · [Hướng dẫn chi tiết](BTLec10/README.md) · [Vết demo](BTLec10/verification/eight.log) · [Ảnh chạy](BTLec10/verification/powershell.png)

## A. Thông tin học phần và sinh viên

| Nội dung | Thông tin |
|---|---|
| Trường | Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh |
| Khoa | Công nghệ Thông tin 2 |
| Học phần | INT1405 Hệ thống Phân tán |
| Học kỳ và nhóm lớp | Học kỳ 1, năm học 2026–2027 · Nhóm 2 |
| Họ và tên | Lương Thị Như Huỳnh |
| Mã sinh viên | N23DCCN096 |
| Email trường | n23dccn096@student.ptithcm.edu.vn |

## B. Bài tập chương 10

Dùng một Key Server và tám Group Client để kiểm chứng cấp lại khóa khi thành viên thay đổi. Mỗi bản tin nhóm phải được mã hóa bằng khóa gốc hiện hành và chỉ phát khi người gửi thỏa chính sách.

### Yêu cầu được giao

> Key Controller managing LKH binary tree across 8 multicast clients (O(log N) Join/Leave), AES-256-GCM, and ABAC engine.

> Key Server & client code, forward/backward secrecy verification trace, design report.

**Công nghệ theo đề** — Python, Java, or Go (Sockets + AES-GCM).

8 Group Client ↔ TCP ↔ Key Server, cây LKH và ABAC. Cây nhị phân LKH có tám lá và chiều cao h = 3. Mỗi thành viên giữ khóa lá và ba khóa tổ tiên gồm khóa gốc. Bộ điều khiển lưu vị trí, khóa và phiên bản khóa (epoch) trong RAM. Kênh riêng xác thực bằng khóa cấp trước.

Theo thuật ngữ của đề, **Forward Secrecy khi JOIN** ngăn người mới đọc tin cũ. **Backward Secrecy khi LEAVE** ngăn người rời nhóm đọc tin mới. Mỗi lần thay đổi chỉ cập nhật đường từ lá tới gốc. Demo tự tạo cấu hình tạm.

### Cài đặt trên Windows

Dùng Python 3.11 trở lên và PowerShell. Các lệnh đã được thử với Python 3.14.3. Cài các gói từ requirements.txt trong môi trường ảo riêng.

Tải mã nguồn bằng Git và chuyển vào thư mục gốc của repo. Nếu đã giải nén mã nguồn, mở PowerShell tại thư mục chứa README này và bỏ qua khối đầu.

~~~powershell
git clone https://github.com/moseking/int1405-lab-10.git
Set-Location .\int1405-lab-10
~~~

Từ thư mục gốc của repo, chạy lần lượt các khối sau trong cùng cửa sổ PowerShell.

~~~powershell
Set-Location -LiteralPath .\BTLec10\Lab10
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
~~~

### Chạy chương trình

~~~powershell
.\.venv\Scripts\python.exe -B demo_full.py
.\.venv\Scripts\python.exe -B demo.py --logs run
~~~

### Chạy demo trên PowerShell

Trong phiên PowerShell ở ảnh dưới, `python` trỏ tới trình thông dịch của môi trường ảo. Các lệnh phía trên dùng đường dẫn đầy đủ tới trình thông dịch này.

![Tám thành viên tham gia và một thành viên rời nhóm trên PowerShell](BTLec10/verification/powershell.png)

Tám thành viên xác thực tin ở epoch 8. Khi Client_7 rời nhóm, bảy thành viên còn lại xác thực được tin ở epoch 9.

Đối chiếu [nhóm thưa](BTLec10/verification/demo.log) với [nhóm đủ tám thành viên](BTLec10/verification/eight.log). Phiên đủ tám thành viên dùng 5 khối khi một người rời nhóm, do tầng cuối chỉ còn một nhánh nhận khóa.

[Kiểm tra quyền gửi theo vai trò và thời gian](BTLec10/verification/powershell-policy.png)

### Kiểm thử

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

Bộ kiểm thử có **65/65 ca đạt**. [Nhật ký kiểm thử](BTLec10/verification/tests.log)

### Tiêu chí và minh chứng

| Tiêu chí | Trọng số | Yêu cầu của đề | Bằng chứng |
|---|---:|---|---|
| LKH Binary Tree & Rekeying Logic | 35% | Implements O(log N) Join (Forward Secrecy) and Leave (Backward Secrecy) rekeying. | JOIN cuối có 3 khối. LEAVE có 1 + 2 + 2 = 5 khối thay vì mốc 2h = 6 ở slide 39 vì lá rời nhóm không nhận khóa. |
| AES Multicast Encryption & Decryption | 30% | Encrypts multicast payloads using AES-256-GCM with active root group key. | 8 client đọc tin ở epoch 8, còn 7 ở epoch 9. Hai phép thử đọc trái thời điểm đều trả invalid_tag. |
| ABAC Policy Engine Evaluation | 25% | Enforces Subject, Action, and Time attributes before dispatching messages. | Publisher được phép lúc 08:00 và 18:00. Subscriber và yêu cầu lúc 07:59, 18:01 bị từ chối. |
| Code Structure & Design Report | 10% | Clean socket/tree implementation and verification checklist report. | Có 9 PID. Kiểm tra cả nhóm đủ tám client và nhóm thưa chỉ cần một khối khi LEAVE. |

### Giới hạn

Đổi khóa và số khối bọc tăng theo O(log N). Phát cùng bản mã qua các kết nối TCP riêng vẫn cần O(N) lượt gửi. Server mất trạng thái khi dừng. Cơ chế khóa cấp trước chưa cung cấp forward secrecy cấp phiên như trong TLS.
