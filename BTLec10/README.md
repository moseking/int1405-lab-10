# Lecture 10 – Multicast, LKH và ABAC

**Midterm · Lab 10**

[Thuyết minh theo rubric](reports/Lecture10_Thuyet_Minh_Lab.docx) · [Vết chạy](verification/eight.log) · [Ảnh log](verification/trace.png)

Dùng một Key Server và tám Group Client để kiểm chứng cấp lại khóa khi thành viên thay đổi. Mỗi bản tin nhóm phải được mã hóa bằng khóa gốc hiện hành và chỉ phát khi người gửi thỏa chính sách.

8 Group Client ↔ TCP ↔ Key Server, cây LKH và ABAC. Cây nhị phân LKH có tám lá và chiều cao h = 3. Mỗi thành viên giữ khóa lá và ba khóa tổ tiên gồm khóa gốc. Bộ điều khiển lưu vị trí, khóa và phiên bản khóa (epoch) trong RAM. Kênh riêng xác thực bằng khóa cấp trước.

[demo_full.py](Lab10/demo_full.py) mở tám client và một Key Server. [test_full.py](Lab10/tests/test_full.py) kiểm tra các cây từ 2 đến 32 lá và lỗi khi tạo khối khóa. Nhóm thưa được giữ trong [demo ban đầu](verification/demo.log). Xem [hướng dẫn chi tiết](Lab10/README.md).

## Chạy nhanh và kiểm tra

Mở PowerShell mới tại thư mục BTLec10. Dùng Python 3.11 trở lên. Hai lệnh tạo môi trường và cài gói chỉ cần chạy lần đầu.

~~~powershell
Set-Location .\Lab10
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -B demo_full.py
.\.venv\Scripts\python.exe -B demo.py --logs run
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

**Kết quả đã kiểm tra** trên Windows 11 với Python 3.12.16 là 65/65 ca đạt. Xem [kiểm thử](verification/tests.log).

- **Cây khóa (35%)** — JOIN cuối có 3 khối. LEAVE có 1 + 2 + 2 = 5 khối thay vì mốc 2h = 6 ở slide 39 vì lá rời nhóm không nhận khóa.
- **AES-GCM (30%)** — 8 client đọc tin ở epoch 8, còn 7 ở epoch 9. Hai phép thử đọc trái thời điểm đều trả invalid_tag.
- **ABAC (25%)** — Publisher được phép lúc 08:00 và 18:00. Subscriber và yêu cầu lúc 07:59, 18:01 bị từ chối.
- **Kiểm chứng (10%)** — Có 9 PID. Kiểm tra cả nhóm đủ tám client và nhóm thưa chỉ cần một khối khi LEAVE.

## Giới hạn của demo

Đổi khóa và số khối bọc tăng theo O(log N). Phát cùng bản mã qua các kết nối TCP riêng vẫn cần O(N) lượt gửi. Server mất trạng thái khi dừng. Cơ chế khóa cấp trước chưa cung cấp forward secrecy cấp phiên như trong TLS.

Các ví dụ bên dưới dùng cửa sổ PowerShell mới tại thư mục được chỉ định. Thư mục verification lưu lần chạy theo bảng chấm. Các log cũ được giữ để đối chiếu.

[Hướng dẫn Lab 10](Lab10/README.md) trình bày cấu trúc, cách cài đặt trên Windows, chạy server, các client, demo và hai bộ kiểm thử. Các lệnh chạy từ Lab10.

- [Lý thuyết](Lecture10_LyThuyet.docx), [bài giải](Lect10_BTLyThuyet.docx) và [bản đồ kiến thức](Lecture10_Knowledge_Map.md).
- [Thuyết minh Lab](reports/Lecture10_Thuyet_Minh_Lab.docx), [log](Lab10/logs/) và [ảnh minh chứng](Lab10/screenshots/).
