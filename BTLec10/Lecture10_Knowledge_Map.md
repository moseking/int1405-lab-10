# Lecture 10 — Bản đồ kiến thức kế thừa

Bảng dưới dùng số trang tính từ đầu từng PDF. Danh mục cuối tài liệu ghi tên 12 tệp slide của môn học (533 trang). Lecture 10, slide 33–40 (trang 38–45), là căn cứ cho bài tính, câu hỏi, Lab và rubric.

| Lecture | Chủ đề đã học | Nội dung có thể kế thừa | Ứng dụng trong Lecture 10 | Lý do |
| --- | --- | --- | --- | --- |
| **01 — Overview**, 21 trang | Tính chất hệ phân tán, transparency, openness, tập trung và phân tán | Tách chính sách khỏi cơ chế ở tr. 7, kiến trúc ở tr. 14–16 | ABAC tách khỏi TCP và mật mã. Controller tập trung. | Chính sách có thể thay đổi độc lập. Một controller đủ cho bài mô phỏng. |
| **02 — Distributed Communication and Naming**, 38 trang | Ngăn xếp, RPC, marshaling, sockets, MOM và định danh | Byte order và marshaling ở tr. 12–13, sockets ở tr. 19, multicast tầng ứng dụng và định danh ở tr. 29–30 | Length prefix big-endian, JSON, TCP fan-out và Member ID riêng với địa chỉ kết nối. | Các tiến trình thống nhất biên bản tin và định danh thành viên. |
| **03 — Time and Synchronization**, 54 trang | Giờ vật lý, Lamport, vector, TrueTime và thứ tự | Thứ tự sự kiện ở tr. 23–32, phân biệt thời gian và thứ tự ở tr. 44–47 | ABAC đọc giờ phía controller. Epoch đơn điệu đánh dấu thay đổi membership. | Giờ chính sách và số phiên bản khóa phục vụ hai việc khác nhau. |
| **04 — Processes and Coordination**, 40 trang | Process, thread, server stateful, mutual exclusion, election | Luồng xử lý ở tr. 4–8 và vùng tới hạn ở tr. 14–15 | Mỗi client là tiến trình riêng. Server xử lý kết nối bằng thread và dùng khóa cục bộ để tuần tự hóa JOIN/LEAVE. | Tránh hai thay đổi cập nhật cùng một phiên bản cây. |
| **05 — Transactions and Fault Tolerance**, 54 trang | ACID, 2PC/3PC, mô hình lỗi, checkpoint, logging | Chuẩn bị trước khi công bố ở tr. 4–10, phân biệt lỗi và phục hồi ở tr. 17–28 | Chuẩn bị đường khóa và các khối đã mã hóa trước khi cập nhật cây và tăng epoch. Kết nối lỗi được loại khỏi nhóm và rekey tiếp. | Tránh công bố key path dở dang. Trạng thái của bài Lab nằm trong RAM. |
| **06 — Consistency and Replication**, 47 trang | Các mô hình nhất quán, replica management, gossip, primary–backup | Thứ tự quan sát ở tr. 8–12 và điểm điều phối ở tr. 39–40 | Controller phát trạng thái có epoch. Client kiểm tra thứ tự trước khi áp dụng. | Client phải nhận rekey trước multicast cùng epoch. |
| **07 — Consistency Models**, 46 trang | Sequential, causal, FIFO và bảo đảm theo phiên | FIFO và monotonic reads ở tr. 20–21, 29–36 | Phát rekey theo thứ tự TCP trên từng kết nối và từ chối epoch cũ. | Key path của client đang hoạt động phải tiến theo epoch. |
| **08 — Consistency Protocols and Quorum Systems**, 46 trang | Push/pull, gossip, cache, primary, SMR và quorum | Push ở tr. 9, thứ tự multicast ở tr. 25, quorum ở tr. 26–27 | Controller chủ động phát rekey. Dùng thứ tự cục bộ tại nguồn. | Đây là hệ một controller, không cần replica hay bỏ phiếu. |
| **09 — Security Concepts**, 47 trang | AES, khóa phiên, nonce, PKI, xác thực, replay và quyền truy cập | AES ở tr. 15, PKI tr. 24–26, nonce và kênh bảo mật tr. 27–30, ACL tr. 38–39 | AES-GCM, thông tin xác thực cấp trước, kênh riêng và kiểm tra replay. | Kế thừa nguyên tắc xác thực và phân tách khóa. LKH là cơ chế khóa nhóm của Lab 10. |
| **10 — Security Mechanisms**, 45 trang | PKI, LKH, ABAC, hệ thống bảo mật | LKH tr. 11–18, ABAC tr. 20, đề Lab và rubric tr. 41–45 | Nguồn yêu cầu gốc cho quản lý nhóm, AES-GCM và policy theo giờ. | Đề bài phân biệt quyền xuất bản với quyền nhận multicast. |
| **11 — Web Services and SOA**, 47 trang | HTTP, SOAP, REST, microservices, mTLS và observability | Hợp đồng ở tr. 25, mTLS/least privilege ở tr. 32, log ở tr. 39 | Đối chiếu việc đặc tả message và chỉ log metadata. Kiến trúc Lab vẫn là socket trực tiếp. | Hợp đồng rõ và trace giúp kiểm thử. Không cần HTTP, OAuth hay service mesh. |
| **12 — Distributed File Systems**, 48 trang | NFS, AFS, Coda, GFS/HDFS, object storage và tổng kết | Kerberos/ACL ở tr. 28, truyền thông ở tr. 32, LKH/ABAC trong tổng kết tr. 37 | Liên hệ phân biệt xác thực và quyền, so sánh multicast tầng ứng dụng. | Chủ đề DFS bổ trợ lý thuyết. Lab không triển khai file server. |

## Kinh nghiệm từ các Lab

- Lab 09 dùng ba tiến trình thật, framing length-prefix, JSON, timeout, khóa tách mục đích, cấu hình demo riêng và ca kiểm thử âm. Lab 10 giữ cách tổ chức và cô lập loopback. Key Server của bài này dùng LKH và AES-256-GCM.
- Lab 04 gợi ý dùng các tiến trình độc lập và một điểm tuần tự hóa. Lab 05 gợi ý chuẩn bị trạng thái trước khi công bố và thử các đường lỗi. Lab 08 gợi ý thử bằng loopback, tách unit khỏi integration và đặt giới hạn nhận.
- Theo slide 09, 12 và 39, JOIN bảo vệ dữ liệu trước khi gia nhập (Forward Secrecy), còn LEAVE bảo vệ dữ liệu sau khi rời nhóm (Backward Secrecy). Một số tài liệu dùng hai tên theo chiều ngược lại. Các phép thử trong Lab xác định rõ ai không đọc được bản tin nào.
- Slide 34 và ví dụ ở slide 39 tính theo d × h. Với cây nhị phân cao 3, ví dụ cho 2 × 3 = 6 khối. Trong [lượt chạy đủ tám client](verification/eight.log), khi Client_7 rời nhóm, tầng dưới cùng chỉ còn một nhánh cần nhận khóa. Hai tầng trên có hai nhánh mỗi tầng, nên máy chủ tạo 1 + 2 + 2 = 5 khối. Số khung TCP còn phụ thuộc số client nhận.

## Danh mục slide theo chương

| Chương | Tên tệp trong bộ slide INT1405 |
|---|---|
| 01 | `Lect01_Overview.pdf` |
| 02 | `Lect02_Distributed_Communication_and_Naming.pdf` |
| 03 | `Lect03_time_and_synchronization.pdf` |
| 04 | `Lect04_processes_and_coordination.pdf` |
| 05 | `Lect05_transactions_and_fault_tolerance.pdf` |
| 06 | `Lect06_consistency_and_replication.pdf` |
| 07 | `Lect07_consistency_models.pdf` |
| 08 | `Lect08_consistency_protocols and quorum_systems.pdf` |
| 09 | `lect09_security_concepts.pdf` |
| 10 | `lect10_security_mechanisms.pdf` |
| 11 | `Lect11_web_services_soa.pdf` |
| 12 | `Lect12_distributed_file_systems.pdf` |
