# Lab 10 — Secure Group Multicast & ABAC Policy Simulator

Key Server quản lý cây khóa nhóm LKH trong RAM và kiểm tra ABAC trước khi gửi dữ liệu. Mỗi Group Client chạy trên một tiến trình riêng. Server mã hóa payload đúng một lần bằng AES-256-GCM rồi gửi cùng ciphertext tới các thành viên qua các kết nối TCP loopback riêng. Đây là multicast ở tầng ứng dụng.

## Cấu trúc

| Tệp hoặc thư mục | Vai trò |
| --- | --- |
| server.py, client.py | Tiến trình điều phối và CLI thành viên |
| lkh_tree.py, key_manager.py | Cây nhị phân, quyền sở hữu khóa, sinh và áp dụng block rekey |
| crypto_utils.py, multicast.py | CSPRNG, HKDF-SHA256 và AES-256-GCM |
| abac.py | Quyết định xuất bản dựa trên Role, Action, Resource và Time |
| protocol.py, config.py | JSON framing, kênh PSK, cấu hình riêng của controller và client |
| demo.py | Chạy kịch bản với các tiến trình TCP thật và thu log |
| tests/ | 9 tệp, gồm kiểm thử đường khóa và phiên TCP tám client |
| requirements.txt, .gitignore | Phụ thuộc Python và loại trừ cấu hình sinh cục bộ |
| logs/, screenshots/ | Bằng chứng thực nghiệm |

Lab áp dụng giao tiếp TCP và marshaling của Lecture 02, thứ tự sự kiện của Lecture 03, vùng tới hạn từ Lecture 04, chuẩn bị trạng thái trước khi công bố từ Lecture 05 và xác thực, nonce, quản lý khóa từ Lecture 09. Epoch do một controller cấp tuần tự. Xem bản đồ kiến thức ở thư mục cha để đối chiếu 12 Lecture.

## Chuẩn bị trên Windows 11

Cài Python 3.11 trở lên và mở PowerShell tại thư mục Lab10. Chạy khởi tạo cấu hình một lần. config.py tạo khóa riêng cho từng client và bảng Role phía server. Tệp cấu hình mặc định nằm trong .lab10, đã được loại khỏi Git. Cấu hình lưu bí mật dạng Base64 nên quyền truy cập tệp cần giới hạn cho chủ thể được phép.

~~~powershell
# Mở PowerShell tại BTLec10/Lab10
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe config.py init
~~~

Client_1 là Publisher. Các danh tính mẫu còn lại là Subscriber. config.py init hỗ trợ --capacity 2, 4, 8, 16 hoặc 32. Để dùng bộ cấu hình mới, chọn một thư mục chưa tồn tại với --dir và truyền đường dẫn tương ứng cho --config.

## Demo đủ tám client

Chạy `.\.venv\Scripts\python.exe -B demo_full.py`. Đối chiếu [log đủ 8 client](../verification/eight.log) với [Lab Report](../reports/Lecture10_Lab_Report.docx). KeyManager dùng plan và apply_path trong vùng khóa của server. Mỗi lần chỉ thay các nút trên đường đến gốc. API snapshot độc lập vẫn sao chép cây để bảo toàn phiên bản cũ cho người gọi. Số khối và số nút cập nhật là O(log N), phát tới N kết nối riêng có chi phí O(N).

- [x] Client_3 nhận đường khóa mới, đọc tin cũ gặp invalid_tag.
- [x] Cả tám client xác thực được tin ở epoch 8.
- [x] Sau LEAVE, bảy client còn lại đọc được tin ở epoch 9. Client_7 gặp invalid_tag.
- [x] Publisher được phép trong giờ và Subscriber bị từ chối.

## Demo nhóm thưa

~~~powershell
.\.venv\Scripts\python.exe demo.py
~~~

Lệnh tự tạo cấu hình tạm, chọn cổng khả dụng, mở một Key Server và bốn tiến trình client cho kịch bản 12:00. Nó mở một nhóm khác gồm một server và ba client để thử 07:59. Log từng tiến trình và tóm tắt được ghi vào logs. Khi chạy lại với cùng thư mục log, demo sẽ làm mới các log do nó sinh. Có thể dùng --logs để ghi vào một thư mục khác.

Lần chạy bàn giao có trace thực tế trong [demo.log](logs/demo.log), [noon-server.log](logs/noon-server.log) và [morning-server.log](logs/morning-server.log). Trace hiển thị PID, epoch, số block và kết quả xác thực. Không in khóa hay plaintext của multicast. Tên ảnh trong screenshots mô tả log gốc được hiển thị trong trình render nền, không phải ảnh chụp phiên desktop.

## Demo tương tác qua PowerShell

Mở một cửa sổ cho server. Chọn thư mục captures mới mỗi lần demo để giữ các bản ghi ciphertext của lần chạy trước. Cờ --demo-time cố định đồng hồ ở server để tái lập kết quả.

~~~powershell
.\.venv\Scripts\python.exe server.py --demo-time 12:00 --capture-dir captures
~~~

Chờ event listening. Mở riêng một cửa sổ cho mỗi lệnh client dưới đây.

~~~powershell
# Cửa sổ Client_1
.\.venv\Scripts\python.exe client.py --config .lab10\Client_1.json

# Cửa sổ Client_4
.\.venv\Scripts\python.exe client.py --config .lab10\Client_4.json

# Cửa sổ Client_7
.\.venv\Scripts\python.exe client.py --config .lab10\Client_7.json

# Cửa sổ Client_3
.\.venv\Scripts\python.exe client.py --config .lab10\Client_3.json
~~~

Gõ từng lệnh bên dưới vào cửa sổ client được chỉ định. Sau mỗi JOIN hoặc LEAVE, đợi event reply và keys_updated ở các thành viên cần cập nhật.

| Thứ tự | Client | Lệnh | Quan sát |
| ---: | --- | --- | --- |
| 1 | 1, 4, 7 lần lượt | join | Các epoch 1–3, key path dài 4 |
| 2 | 1 | tree | Cây cao 3, các leaf 8, 11, 14 đang hoạt động |
| 3 | 1 | publish Ban tin truoc JOIN | Bản ghi captures/multicast-3-1.json |
| 4 | 3 | join | Epoch 4, 3 block bọc K₅ mới, K₂ mới và K₁ mới |
| 5 | 3 | probe captures/multicast-3-1.json | invalid_tag, JOIN bảo vệ bản tin cũ (Forward Secrecy) |
| 6 | 1 | publish Ban tin sau JOIN | Cả bốn thành viên nhận được multicast |
| 7 | 7 | leave | Epoch 5, 1 block bọc K₁ mới bằng K₂ |
| 8 | 1 | publish Ban tin sau LEAVE | Client_1, Client_3, Client_4 nhận dữ liệu epoch 5 |
| 9 | 7 | probe captures/multicast-5-1.json | invalid_tag, LEAVE bảo vệ bản tin mới (Backward Secrecy) |
| 10 | 1 | probe-rekey captures/rekey-4.json | stale_epoch khi thử rekey cũ |
| 11 | 3 | publish Thu gui cua Subscriber | publisher_required |

probe và probe-rekey chỉ kiểm tra bản ghi cục bộ. Chúng không thay đổi key path và không gửi yêu cầu publish. Root Group Key mới được nhận diện bằng epoch trong trace. Dùng quit để thoát client và Ctrl+C để dừng server. Để thử ngoài giờ, khởi động lại server với --demo-time 07:59, kết nối và JOIN lại từ các client. Lệnh publish của Client_1 trả outside_publish_window. Khi bỏ --demo-time, server dùng giờ cục bộ với độ phân giải phút, tính cả 08:00 và 18:00. Nếu cổng 9100 bận, đặt cùng --port khác ở server và client.

## Cơ chế và giới hạn

Theo slide 09, 12 và 39, JOIN bảo vệ dữ liệu trước khi gia nhập (Forward Secrecy), còn LEAVE bảo vệ dữ liệu sau khi rời nhóm (Backward Secrecy). Một số tài liệu dùng hai tên theo chiều ngược lại. Các phép thử trong Lab xác định rõ ai không đọc được bản tin nào.

Server xác định tài nguyên duy nhất là nhóm multicast (`multicast_group`). Server kiểm tra tư cách thành viên và ACK của epoch trước khi xét Role, Action, Resource và giờ. Client không thể tự chỉ định Role, Resource hay giờ. LEAVE không xóa danh tính đã đăng ký nên thành viên có thể JOIN lại nếu còn quyền.

- HELLO chứa ID và nonce client. Nonce server và PSK cấp trước cùng dẫn xuất hai khóa kết nối tách theo chiều. Chỉ kênh vượt qua chứng minh AEAD có thể thao tác. Server gán Role từ cấu hình theo ID đã xác thực.
- JSON qua TCP dùng tiền tố 4 byte big-endian, giới hạn frame 1 MiB và thời hạn mỗi frame 3 giây. Frame chạy qua vòng đọc/ghi đủ byte. Mỗi kênh có sequence tăng dần và mỗi yêu cầu có ID tăng dần.
- JOIN thay các KEK tổ tiên, bọc khóa mới bằng khóa nút cũ cho những thành viên đã giữ nó và cấp đường dẫn hiện hành cho người mới qua kênh riêng. LEAVE thay các tổ tiên còn hoạt động, bọc từng khóa bằng khóa nhánh con còn người giữ. Bản tin rekey mang MSG_TYPE, REKEY_NODE_ID, KEY_EPOCH và PAYLOAD. Under_Node_ID chỉ khóa bọc. Client xác minh toàn bộ block cần thiết trước khi thay key path.
- Demo dùng 8 slot. Khi Client_7 rời, nhánh phải vắng thành viên nên chỉ root cần phân phối khóa mới. Trong test cây đủ 8 thành viên, cùng LEAVE tạo 5 block gồm một ở tầng đáy và hai ở mỗi tầng trên. Slide 39 dùng quy ước 2 × 3 = 6. Số block và số TCP frame là hai đơn vị khác nhau.
- Một khóa cục bộ tuần tự hóa các chuyển tiếp và fan-out. Mất kết nối làm member bị loại và phát rekey tiếp. Client từ chối epoch cũ, phát hiện bỏ epoch và phải kết nối lại nếu bản cập nhật không hợp lệ. ACK xác nhận khóa hiện hành trước khi member được phép publish. Gửi đồng bộ dưới khóa khiến client chậm có thể làm tăng độ trễ trong giới hạn timeout.
- AES-256-GCM xác thực ciphertext cùng AAD chứa epoch, sequence và sender. Nonce 96 bit ghép epoch 64 bit và bộ đếm 32 bit. Payload UTF-8 tối đa 64 KiB, có thể rỗng. Bọc KEK dùng khóa dẫn xuất với ngữ cảnh riêng.
- Mô phỏng một controller chạy trên 127.0.0.1. Restart mất membership và key path; client phải JOIN lại. Kênh PSK phục vụ học tập, thiếu forward secrecy theo nghĩa TLS. Tính bí mật qua thay đổi nhóm giả định khóa cấp trước và các thành viên còn quyền không làm lộ KEK. Khóa chung bảo vệ ciphertext nhưng không cung cấp chữ ký riêng cho từng publisher.

## Chạy test

Chạy toàn bộ 55 ca đơn vị và 10 ca tích hợp bằng lệnh dưới đây.

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
~~~

[Nhật ký toàn bộ](../verification/tests.log) ghi nhận 65/65 ca đạt. Hai nhóm gồm [55 ca đơn vị](logs/unit-tests.log) và [10 ca tích hợp](logs/integration-tests.log). Trong test_full.py, hai ca của PathTests thuộc nhóm đơn vị và ca chạy tám client của FullIntegrationTests thuộc nhóm tích hợp.

## Đối chiếu kỹ thuật

- Lecture 10, trang 41–45 của PDF (lect10_security_mechanisms.pdf) xác định đề Lab và rubric.
- [RFC 2627](https://www.rfc-editor.org/info/rfc2627/) mô tả quản lý khóa multicast theo cây.
- [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) mô tả AES-GCM, AAD và yêu cầu nonce riêng theo khóa.
