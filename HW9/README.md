# HW9 — Chat TCP đa luồng, mã hóa AES-256-CBC (PBKDF2)

Server đa client dùng **pthread (mỗi client một thread)**, chat và gửi file
được mã hóa bằng **AES-256-CBC** thật (OpenSSL EVP). Khóa mã hóa dẫn xuất từ
mật khẩu bằng **PBKDF2-HMAC-SHA256**, IV ngẫu nhiên cho mỗi tin nhắn.

- **File chính:** `server.c` (433 dòng), `client.c` (278 dòng), `Makefile`,
  `account.txt`, `text.txt`
- **Ngày trong file:** 05/12/2025

> Lưu ý: bản file rời gửi trước là bản nháp cũ dùng XOR đơn giản. Bản trong
> repo này là bản zip nộp ngày 05/12/2025, đã chuyển sang AES-256-CBC.

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # gcc -Wall -O2, LIBS = -lcrypto -lpthread
./server 5500
./client 127.0.0.1 5500
```

## Dữ liệu: `account.txt`

Mỗi dòng `username:password`, **không có cột status** (khác HW5/HW7/HW8):

```
hust:hust123
soict:soict123
haianhant:haianhant
professorVanTong:123456
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Giao thức

**Frame:** giống các bài trước — 4 byte độ dài (network byte order) + payload.
Server chấp nhận frame tới 50 MB, client tới 10 MB.

**Lệnh điều khiển (gửi plaintext, không mã hóa):**

| Frame | Server trả về |
|---|---|
| `REGISTER:user:pass` | `OK:Registered` / `ERR:User exists` / `ERR:Bad REGISTER format` |
| `LOGIN:user:pass` | `OK:Logged in` / `ERR:Login failed` / `ERR:Bad LOGIN format` |

Đăng ký ghi thêm dòng mới vào `account.txt` (có khóa mutex để nhiều thread
không ghi đè nhau). Không có khóa tài khoản sau N lần sai như HW5/HW7.

**Tin nhắn mã hóa:** `ENCMSG|<username>|` + IV (16 byte) + ciphertext.

- Khóa: `PBKDF2-HMAC-SHA256(password, salt = username, 10000 vòng, 32 byte)`.
- Mã hóa: AES-256-CBC qua OpenSSL EVP, IV sinh ngẫu nhiên bằng `RAND_bytes`
  cho **mỗi** tin nhắn.
- Server tra mật khẩu của người gửi trong `account.txt`, dẫn xuất khóa,
  giải mã. Nếu plaintext bắt đầu bằng `FILE|` thì lưu file vào
  `recv_files/recv_<sender>_<epoch>_<tên file>` (tên file được khử `/` và `\`
  thành `_` để chống thoát thư mục), rồi broadcast.
- Broadcast: server mã hóa lại plaintext **riêng cho từng người nhận** bằng
  khóa dẫn xuất từ mật khẩu của người nhận, gửi frame `MSG|<sender>|` + IV +
  ciphertext. Người nhận giải mã bằng khóa của chính mình.

## Server (đa luồng)

- Mỗi client được `accept` thì tạo một `pthread` riêng (`handle_client`),
  tối đa 32 client (`MAX_CLIENTS`), đầy thì trả `ERR:Server full`.
- Hai mutex: `clients_mutex` bảo vệ mảng client, `acc_mutex` bảo vệ việc
  đọc/ghi `account.txt`. Khi client ngắt kết nối, thread dọn slot của mình
  rồi `pthread_exit`.

## Client

- Vòng lặp `R` đăng ký / `L` đăng nhập trước, sau đó chạy một thread nhận
  (`recv_thread`) để vừa nhận tin vừa nhập lệnh.
- Lệnh sau khi đăng nhập: gõ tin nhắn để chat, `/sendfile <đường dẫn>` để gửi
  file, `/quit` để thoát. File được đọc toàn bộ vào RAM rồi gửi trong một
  payload mã hóa duy nhất (`FILE|<tên file>|` + nội dung).

## File test mẫu

- `text.txt` (44 byte): `Content: Hello, I'm Hai Anh from SoICT, HUST` — file
  text mẫu để gửi thử. Trong zip gốc còn có file server đã nhận được
  (`recv_files/recv_haianhant_1764926622_text.txt`, nội dung giống hệt).
- `Image.JPEG` (1.788.618 byte): ảnh test dùng chung với HW7/HW8/HW11, trong
  zip gốc có cả bản server nhận từ `professorVanTong`
  (`recv_files/recv_professorVanTong_1764926570_Image.JPEG`). Ảnh và file
  `recv_*` là file nhị phân / sinh ra khi chạy nên **không** đưa lên repo.

## Kiến thức học được

- **Đa luồng với pthread:** một thread cho mỗi client (`pthread_create`),
  mảng client dùng chung được bảo vệ bằng mutex (`pthread_mutex_lock/unlock`),
  dọn dẹp tài nguyên khi thread kết thúc.
- **Mã hóa đối xứng chuẩn:** AES-256-CBC qua OpenSSL EVP
  (`EVP_EncryptInit_ex` / `Update` / `Final_ex`, tương tự cho giải mã),
  IV ngẫu nhiên mỗi tin nhắn, padding PKCS#7 do EVP tự xử lý.
- **Dẫn xuất khóa PBKDF2:** `PKCS5_PBKDF2_HMAC` với SHA-256, salt là username
  (mỗi user một khóa dù cùng mật khẩu), 10.000 vòng lặp để chống brute-force.
- **Mã hóa lại theo người nhận (per-recipient re-encryption):** server giải mã
  bằng khóa người gửi rồi mã hóa lại bằng khóa từng người nhận — mô hình
  "server trung gian đáng tin" thay vì mã hóa đầu-cuối.
- **Giao thức frame có giới hạn:** prefix độ dài 4 byte + giới hạn 50 MB ở
  server để chống DoS bằng frame khổng lồ.
