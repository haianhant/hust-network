# 🌐 HUST — Network Programming (IT4062)

<p align="center">
  <img src="https://img.shields.io/badge/HUST-IT4062-red?style=for-the-badge" alt="HUST IT4062">
  <img src="https://img.shields.io/badge/Language-C-00599C?style=for-the-badge&logo=c&logoColor=white" alt="Language C">
  <img src="https://img.shields.io/badge/Socket-TCP%20%2F%20UDP-2ea44f?style=for-the-badge" alt="TCP/UDP">
  <img src="https://img.shields.io/badge/Build-make%20%7C%20gcc-ff9800?style=for-the-badge" alt="make gcc">
</p>

<p align="center">
  <b>Bài tập lập trình mạng — từ socket đầu tiên đến server chat đa client có mã hóa.</b><br>
  <i>From the first socket to a multi-client encrypted chat server.</i>
</p>

---

Bài tập môn **IT4062 — Network Programming**, trường Đại học Bách khoa Hà Nội (HUST),
làm trong học kỳ 2025.1 (các tuần 1–12). Toàn bộ bằng **C (C99/C11)** với socket Berkeley,
`gcc` + `make`, chạy trên Linux / WSL.

| | |
|---|---|
| 👤 **Tác giả** | Nguyễn Hữu Hoàng Hải Anh — MSSV **20226010** |
| 🏫 **Trường / môn** | HUST — IT4062 Network Programming |
| 🧰 **Công nghệ** | C · Berkeley sockets · TCP / UDP · `select()` · OpenSSL (SHA-256 / MD5) · libcurl · json-c |
| 🎯 **Mục đích** | Lưu trữ để các em khóa sau tham khảo cách tổ chức bài tập, giao thức tự định nghĩa và cách test |

> Code giữ nguyên như lúc nộp bài — chỉ thêm README mô tả. Đọc để hiểu tư duy
> làm bài, đừng copy nguyên xi đi nộp nhé 😉

## 🗺️ Lộ trình 10 bài tập

| # | Bài | Ngày | Nội dung chính | Điểm nhấn |
|---|---|---|---|---|
| 1 | [📁 HW1](HW1/) | 19/09/2025 | Quản lý tài khoản bằng linked list, đọc/ghi `user.txt` | Bài khởi động, chưa có mạng |
| 2 | [📁 HW3](HW3/) | 03/10/2025 | DNS resolver: tên miền ↔ IPv4, tra cứu ngược, VirusTotal, crawl web ra CSV | `getaddrinfo` · libcurl · json-c |
| 3 | [📁 HW5](HW5/) | 17/10/2025 | UDP server/client: đăng nhập, đổi mật khẩu | Mật khẩu mới lưu dạng SHA-256 |
| 4 | [📁 HW6](HW6/) | 24/10/2025 | TCP: giao thức nhị phân tự định nghĩa, gửi chuỗi / file text / ảnh | MD5 · header 16 byte |
| 5 | [📁 HW7](HW7/) | 31/10/2025 | TCP: đăng nhập có cấu trúc, gửi file lớn >10 MB | Checksum SHA-256 · header 24 byte |
| 6 | [📁 HW8](HW8/) | 07/11/2025 | TCP đa client với `select()`: chat nhiều người + gửi file mã hóa | Vernam XOR, khóa = MSSV `20226010` |
| 7 | [📁 HW9](HW9/) | 05/12/2025 | Chat TCP đa luồng (pthread), mã hóa AES-256-CBC | PBKDF2 · IV ngẫu nhiên · mã hóa lại theo người nhận |
| 8 | [📁 HW10](HW10/) | 13/12/2025 | Chat TCP: fork mỗi client, pipe + `select()` | AES + SHA-256 hash kiểm tra toàn vẹn |
| 9 | [📁 HW11](HW11/) | 19/12/2025 | Chat TCP: Signal-Driven I/O (`SIGIO`) | `O_ASYNC` · `MSG_PEEK` · client tự lưu file |
| 10 | [📁 HW12](HW12/) | 16/01/2026 | Chat TCP: `select()` đơn luồng + cơ chế ACK | State machine · chống traversal · bản tổng hợp |

> ⏳ Chưa có **HW2** và **HW4** trong đợt này — sẽ bổ sung sau nếu còn file.

Mỗi thư mục có **README riêng** mô tả chi tiết: giao thức, định dạng gói tin,
cách build/chạy, file dữ liệu mẫu và kết quả chạy thử.

## 📂 Cấu trúc repo

```
hust-network/
├── README.md                 # bạn đang đọc đây
├── .gitignore
├── HW1/  user_management.c   # linked list · user.txt
├── HW3/  resolver.c          # DNS · VirusTotal · crawler → CSV
├── HW5/  server.c  client.c  # UDP · SHA-256
├── HW6/  server.c  client.c  # TCP · giao thức nhị phân · MD5
├── HW7/  server.c  client.c  # TCP · login có cấu trúc · SHA-256 checksum
├── HW8/  server.c  client.c  # TCP · select() · chat · Vernam XOR
├── HW9/  server.c  client.c  # TCP · pthread · AES-256-CBC · PBKDF2
├── HW10/ server.c  client.c  common.h  # fork · pipe · select · AES + SHA-256
├── HW11/ server.c  client.c  common.h  # Signal-Driven I/O (SIGIO)
└── HW12/ server.c  client.c  # TCP · select() · ACK · state machine
```

## 📚 Kiến thức học được

Tóm tắt những khái niệm và kỹ năng mỗi bài tập rèn luyện — đọc theo thứ tự
này là đi hết một lộ trình lập trình mạng cơ bản.

| Bài | Kiến thức cốt lõi |
|---|---|
| **HW1** | Cấu trúc dữ liệu: danh sách liên kết đơn, `struct`, cấp phát/giải phóng bộ nhớ (`malloc`/`free`); đọc/ghi file text, parse chuỗi với `sscanf`; thuật toán sắp xếp nổi bọt (Bubble Sort) |
| **HW3** | DNS: phân giải tên miền (`getaddrinfo`), tra cứu ngược (`gethostbyaddr`), chuyển đổi địa chỉ (`inet_ntop`/`inet_aton`); kiểm tra IPv4 hợp lệ; gọi REST API bằng libcurl, parse JSON bằng json-c; crawl HTML và xuất CSV |
| **HW5** | Socket UDP: `socket`/`bind`/`sendto`/`recvfrom`, mô hình datagram không kết nối; máy trạng thái đăng nhập (username → password → đã đăng nhập); timeout nhận (`SO_RCVTIMEO`); băm mật khẩu SHA-256 bằng OpenSSL |
| **HW6** | Socket TCP: `listen`/`accept`/`connect`, luồng byte (stream) và bài toán framing — tự định nghĩa header nhị phân, chuyển đổi byte order (`htonl`, `htonll` tự viết); `send_all`/`recv_all` để đọc đủ số byte; băm MD5; truyền file; lấy thông tin hệ thống (`uname`, `/proc/cpuinfo`, `/proc/meminfo`) |
| **HW7** | Thiết kế giao thức có cấu trúc: header 24 byte (type/length/algo), mã phản hồi (response code); xác thực toàn vẹn file bằng checksum SHA-256 tính theo luồng (streaming hash); truyền file lớn >10 MB |
| **HW8** | Lập trình I/O đa kênh với `select()`: theo dõi đồng thời listening socket, stdin và nhiều client; mô hình chat broadcast; mã hóa Vernam (XOR với khóa lặp) và cách minh chứng mã hóa bằng hexdump |
| **HW9** | Đa luồng với pthread (mỗi client một thread, mutex bảo vệ dữ liệu dùng chung); mã hóa AES-256-CBC qua OpenSSL EVP, IV ngẫu nhiên; dẫn xuất khóa PBKDF2-HMAC-SHA256; mã hóa lại theo từng người nhận |
| **HW10** | Mô hình fork-per-client + IPC bằng pipe hai chiều; `select()` ở cả cha và con; thu hồi zombie bằng `SIGCHLD`/`waitpid`; kiểm tra toàn vẹn bằng SHA-256 hash nối trước khi mã hóa; tách code dùng chung vào `common.h` |
| **HW11** | Signal-Driven I/O: `O_ASYNC` + `F_SETOWN` + tín hiệu `SIGIO`, vòng lặp chính chỉ `pause()`; socket non-blocking cho listen, blocking cho client; poll không chặn bằng `MSG_PEEK \| MSG_DONTWAIT` |
| **HW12** | `select()` đơn luồng, client đánh index bằng fd (O(1)); cơ chế ACK hai chiều (gửi → broadcast/lưu file → ACK → `ACK_RECEIVED`); chống directory traversal khi lưu file; state machine ở client; `select()` đồng thời stdin + socket |

Kiến thức nền xuyên suốt các bài: lập trình socket Berkeley, phân biệt TCP
(luồng, có kết nối, cần framing) với UDP (datagram, không kết nối), byte order
mạng (network byte order), và cách tổ chức chương trình client/server theo
từng bước (bind → listen → accept → xử lý → đóng kết nối).

## 🚀 Chạy thử nhanh

```bash
# 1. Cài dependency
sudo apt-get install -y build-essential libssl-dev libcurl4-openssl-dev libjson-c-dev

# 2. Build một bài (ví dụ HW8)
cd HW8 && make

# 3. Chạy server ở một terminal, client ở terminal khác
./server 5500
./client 127.0.0.1 5500
```

Từng bài cần thư viện khác nhau — xem README trong thư mục đó.
HW3 cần thêm `libcurl4-openssl-dev` và `libjson-c-dev`; HW5–HW7 cần `libssl-dev`;
HW1 và HW8 chỉ cần `build-essential`.

## ✨ Những gì đáng học từ repo này

- **Thiết kế giao thức theo từng nấc:** từ text thuần (HW5) → header nhị phân
  (HW6) → header + checksum (HW7) → header gọn + chat broadcast (HW8).
- **Byte order & framing:** `htonl`/`htons`, `htonll` tự viết, `send_all`/`recv_all`
  để đọc đủ số byte trên TCP stream.
- **Bảo mật ở mức bài tập:** băm mật khẩu SHA-256 (HW5), checksum toàn vẹn file
  SHA-256 (HW7), mã hóa Vernam XOR với minh chứng hexdump 16 byte đầu (HW8).
- **Đa client:** `select()` theo dõi đồng thời listening socket, stdin và mọi
  client (HW8) — nền tảng để hiểu event loop sau này.

## 📦 Những gì KHÔNG có trong repo (và vì sao)

- **File binary đã biên dịch** (`server`, `client`, `user_management`, `resolver`):
  build lại bằng `make` là được, không cần lưu binary.
- **File `.env` của HW3:** chứa VirusTotal API key thật. Chỉ có `.env.example`
  (tên biến `VT_API_KEY`) để người dùng tự điền key của mình. Không có key thì
  chương trình vẫn chạy, chỉ bỏ qua bước kiểm tra VirusTotal.
- **Báo cáo `.docx` / `.pdf` và ảnh chụp màn hình** (HW5–HW7): file nhị phân,
  không đưa lên repo code này.
- **File test lớn của HW7/HW8** (`bigtext.txt` 11.534.334 byte, `bigImage.JPEG`
  1.788.618 byte, và các file `recv_*`): hai bài dùng chung đúng 1 bộ file test,
  nặng và trùng lặp. Để test gửi file >10 MB, dùng bất kỳ file text/ảnh nào
  >10 MB là được, không nhất thiết phải đúng file gốc.
- **File media lớn của HW9–HW12** (`Image.JPEG` 1.788.618 byte, `NoteBook_Video.mp4`
  12.534.720 byte, các file `recv_*` và `download_*`): file nhị phân / sinh ra
  khi chạy, chỉ dùng để test gửi file — dùng bất kỳ ảnh/video nào tương đương
  là test được, không nhất thiết phải đúng file gốc.
- **File `text.csv` của HW3:** output crawl bị lỗi encoding (ISO-8859, lẫn ký tự
  không phải UTF-8) nên không đưa lên; `links.csv` (mẫu) vẫn giữ lại.

## ⚠️ Lưu ý khi tham khảo

- **Mật khẩu trong `user.txt` / `account.txt` chỉ là tài khoản mẫu của bài tập**
  (ví dụ `hust` / `hust123`), không phải mật khẩu thật. Đừng dùng lại các mật khẩu
  này ở đâu khác; khi chạy thử nên đổi mật khẩu mẫu trước.
- Code bài tập ưu tiên rõ ràng, dễ đọc hơn là an toàn/bền vững: mật khẩu lưu
  plaintext trong file, không mã hóa đường truyền (trừ HW8 mã hóa Vernam XOR
  để minh họa), server HW5 chỉ phục vụ 1 client tại một thời điểm, HW6/HW7
  phục vụ tuần tự từng client. Đừng dùng nguyên trạng cho hệ thống thật.
- Trong HW1, hàm `binarySearch()` thực chất duyệt tuyến tính trên mảng đã sắp xếp,
  không phải tìm kiếm nhị phân — tên hàm giữ nguyên theo code gốc.

---

<p align="center">
  <i>Học mạng thì phải tự tay viết socket — chúc các em debug vui vẻ, đừng để segfault ăn mất buổi tối. 🛠️</i>
</p>
