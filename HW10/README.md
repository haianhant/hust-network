# HW10 — Chat TCP: fork mỗi client + AES-256-CBC kèm kiểm tra toàn vẹn

Nâng cấp từ HW9: server chuyển sang mô hình **fork (mỗi client một process)**,
hai process giao tiếp qua **pipe**, process cha dùng `select()` để điều phối.
Mã hóa vẫn là AES-256-CBC, nhưng nay **nối thêm SHA-256 hash của plaintext
trước khi mã hóa** để bên nhận kiểm tra toàn vẹn.

- **File chính:** `server.c` (339 dòng), `client.c` (244 dòng),
  `common.h` (147 dòng, dùng chung cho cả client và server), `Makefile`,
  `account.txt`
- **Ngày trong file:** 13/12/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # gcc -Wall -O2, LIBS = -lcrypto -lpthread
./server 5500
./client 127.0.0.1 5500
```

## Dữ liệu: `account.txt`

Giống HW9 (`username:password`, không có cột status):

```
hust:hust123
soict:soict123
haianhant:haianhant
professorVanTong:123456
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Mô hình fork + pipe + select

```
                ┌─────────────┐
  client ──────▶│  Child #1   │──pipe──▶┐
  client ──────▶│  Child #2   │──pipe──▶│ Parent (select)
  client ──────▶│  Child #3   │──pipe──▶│  broadcast + lưu file
                └─────────────┘         └──────▶ pipe ──▶ Child ──▶ client
```

- Tối đa 10 client. Mỗi kết nối mới: cha tạo **2 pipe** (child→parent và
  parent→child) rồi `fork()`. Child đóng đầu không dùng, xử lý riêng client
  của mình; cha đóng socket client, chỉ theo dõi đầu đọc của pipe.
- Child dùng `select()` để chờ đồng thời socket client và pipe từ cha.
- Cha dùng `select()` để chờ listening socket và các pipe từ child.
- Khi child nhận tin mã hóa: giải mã + kiểm tra hash, gửi plaintext sang cha
  qua pipe theo định dạng `sender(64 byte) | len(int) | data`. Cha broadcast
  plaintext đó cho các child khác qua pipe ngược, mỗi child mã hóa lại cho
  client của mình rồi gửi xuống.
- `SIGCHLD` + `waitpid(..., WNOHANG)` để thu hồi process con đã thoát,
  tránh zombie process.

## Mã hóa + kiểm tra toàn vẹn (trong `common.h`)

- Khóa: PBKDF2-HMAC-SHA256(password, salt = username, 10.000 vòng, 32 byte),
  giống HW9.
- Gửi: `aes_encrypt_with_hash()` — tính SHA-256 của plaintext, nối hash vào
  cuối plaintext rồi mới mã hóa AES-256-CBC (IV ngẫu nhiên).
- Nhận: `aes_decrypt_verify_hash()` — giải mã, tách 32 byte cuối làm hash,
  tính lại SHA-256 của phần dữ liệu và so sánh. Mã lỗi: `-2` = quá ngắn,
  `-3` = sai hash (tin bị thay đổi). Client in cảnh báo
  `[CẢNH BÁO] Tin nhắn từ ... bị thay đổi! (Sai mã Hash)` khi gặp `-3`.
- `MAX_MSG_SIZE` = 15 MB, đủ cho file video test >10 MB.
- Lưu ý nhỏ trong code gốc: hàm giải mã chạy lại quá trình giải mã lần 2 để
  tính lại độ dài plaintext (đoạn code có ghi chú "Hack fix for len calc") —
  giữ nguyên theo bản nộp.

## Luồng tin nhắn & file

- Lệnh điều khiển: `REGISTER:user:pass` / `LOGIN:user:pass` (giống HW9),
  client gửi dạng `REGISTER:user:pass` hoặc `LOGIN:user:pass`.
- Chat: `ENCMSG|<user>|` + IV + ciphertext (plaintext + hash đã mã hóa).
- File: payload nội bộ `FILE|<tên file>|` + nội dung, mã hóa như tin chat.
  Cha lưu file vào `recv_files/<tên file>` (không gắn timestamp như HW9) và
  in SHA-256 của file đã lưu ra console để minh chứng toàn vẹn.
- Client (menu tiếng Việt): `1. Chat text`, `2. Gửi file (Video/Ảnh...)`,
  `3. Thoát (Quit)`. Thread nhận tin chạy ngầm; nhận được file thì chỉ in
  thông báo `[sender] đã gửi một file` (file đã lưu ở server).

## File test mẫu

`NoteBook_Video.mp4` (12.534.720 byte, ~12 MB): video mẫu để test gửi file
lớn, trong zip gốc có cả bản server đã nhận (`recv_files/NoteBook_Video.mp4`).
File video và bản `recv_*` là file nhị phân / sinh ra khi chạy nên **không**
đưa lên repo.

## Kiến thức học được

- **Mô hình fork-per-client:** mỗi client một process con, process cha điều
  phối; so sánh được với mô hình thread-per-client của HW9 (process nặng hơn
  nhưng cô lập bộ nhớ, crash một client không kéo theo client khác).
- **Giao tiếp liên process (IPC) bằng pipe:** 2 pipe hai chiều cho mỗi child,
  định dạng message nội bộ tự định nghĩa (`sender | len | data`), đọc đủ số
  byte theo từng phần.
- **I/O multiplexing với `select()` ở cả cha và con:** cha chờ nhiều pipe +
  listening socket, con chờ socket + pipe — cùng một kỹ thuật, dùng ở hai tầng.
- **Thu hồi zombie process:** bắt tín hiệu `SIGCHLD`, gọi `waitpid` với
  `WNOHANG` trong handler.
- **Toàn vẹn dữ liệu (integrity):** nối SHA-256 hash vào plaintext trước khi
  mã hóa (hash-then-encrypt), bên nhận giải mã rồi kiểm tra lại hash để phát
  hiện tin bị sửa; phân biệt lỗi giải mã (`-1`), quá ngắn (`-2`) và sai hash (`-3`).
- **Tách code dùng chung:** `common.h` chứa frame, dẫn xuất khóa và mã hóa —
  cả client và server include chung, tránh viết trùng 2 lần như HW9.
