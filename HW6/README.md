# HW6 — TCP: giao thức nhị phân, gửi chuỗi / file text / ảnh

Client/server TCP với giao thức nhị phân tự định nghĩa. Client gửi được
chuỗi bất kỳ, file text, hoặc ảnh chụp màn hình; server kiểm tra và lưu lại.

- **File chính:** `server.c` (174 dòng), `client.c` (204 dòng), `Makefile`
- **Ngày trong file:** 24/10/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # server: -lcrypto (MD5) ; client: không cần lib ngoài
./server 5500
./client 127.0.0.1 5500
```

## Giao thức (TCP, header 16 byte)

Mỗi message bắt đầu bằng header:

```
type     : uint32, network byte order
name_len : uint32, network byte order
data_len : uint64, network byte order (hàm htonll tự viết)
name     : name_len byte (nếu có)
data     : data_len byte
```

| `type` | Nghĩa | Xử lý ở server |
|---|---|---|
| 1 | Chuỗi text | Phải toàn ký tự chữ/số, nếu không trả `ERROR: non-alphanumeric`. Đúng thì tính MD5 hex, tách chữ cái và chữ số trong chuỗi hex rồi in ra console server, trả `OK` |
| 2 | File text | Lưu thành `recv_<tên file>`, in toàn bộ nội dung ra console server, trả `OK` |
| 3 | File ảnh | Lưu thành `recv_<tên file>`, mở ảnh bằng `xdg-open` (fork), trả `OK` |

Server dùng `recv_all()` / `send_all()` để đọc/ghi đủ số byte, phục vụ tuần tự
từng client (vòng `accept()` → xử lý đến khi client ngắt → `accept()` tiếp).

## Client (menu)

```
1. Gửi xâu bất kỳ   (nhập chuỗi, rỗng để thoát chế độ 1)
2. Gửi nội dung một file
```

- Chế độ 2: nhập đường dẫn file text, **Enter để dùng `sysinfo.txt`** — file này
  client tự tạo từ `uname()` + dòng `model name` trong `/proc/cpuinfo` +
  dòng `MemTotal` trong `/proc/meminfo` (chỉ tạo nếu chưa có).
- Sau khi gửi file text, client hỏi `Gửi kèm ảnh screenshot? (y/N)`:
  ảnh được tạo bằng `scrot` hoặc ImageMagick `import`, nếu cả hai đều thiếu
  thì tạo file placeholder. Trên WSL (môi trường làm bài) thì giữ nguyên
  `screenshot.png` có sẵn thay vì chụp mới.

## File dữ liệu mẫu đi kèm

- `haianh.txt` — file text mẫu đã gửi thử, nội dung:
  `Nguyen Huu Hoang Hai Anh` / `HUST` / `20226010`.
- `sysinfo.txt` — thông tin máy lúc làm bài (WSL2): Linux 6.6.87.2-microsoft-standard-WSL2,
  CPU AMD Ryzen AI 7 H 350 w/ Radeon 860M, RAM 16.007.360 kB.
- `recv_haianh.txt` và `recv_sysinfo.txt` trong zip gốc là file server đã nhận
  được (nội dung giống file gốc) — **không** đưa lên repo vì là file sinh ra khi chạy.
- `screenshot.png` / `recv_screenshot.png` và `REPORT.docx` trong zip gốc là file
  nhị phân nên không đưa lên repo.

Lưu ý: `MD5()` của OpenSSL 3 đã deprecated nên khi build sẽ có cảnh báo,
chương trình vẫn chạy bình thường.

## Kiến thức học được

- **Socket TCP:** `socket`/`bind`/`listen`/`accept` ở server, `connect` ở client;
  hiểu TCP là luồng byte (stream) — dữ liệu có thể đến thành nhiều mảnh nên
  phải đọc đủ số byte mới xử lý được.
- **Framing — tự định nghĩa giao thức nhị phân:** header 16 byte gồm
  `type` (4) + `name_len` (4) + `data_len` (8), rồi đến tên file và dữ liệu;
  phân biệt 3 loại message: chuỗi (1), file text (2), file ảnh (3).
- **Network byte order:** chuyển đổi `htonl`/`ntohl` cho số 32-bit và tự viết
  `htonll`/`ntohll` cho số 64-bit (dựa vào endianness của máy).
- **Truyền file tin cậy:** `send_all()`/`recv_all()` lặp đến khi đủ số byte,
  đọc file theo chunk 4 KB, server lưu thành `recv_<tên file>`.
- **Băm MD5:** dùng OpenSSL để tính MD5 hex của chuỗi, tách chữ cái và chữ số
  trong chuỗi hex để in ra console server.
- **Lấy thông tin hệ thống:** `uname()` lấy tên hệ thống/kernel/máy, đọc
  `/proc/cpuinfo` (model name) và `/proc/meminfo` (MemTotal) để tạo `sysinfo.txt`;
  chụp màn hình bằng `scrot` / ImageMagick `import`.
