# HW5 — UDP Server/Client: đăng nhập & đổi mật khẩu (SHA-256)

Server UDP quản lý tài khoản trong `account.txt`, client UDP đăng nhập rồi
đổi mật khẩu — mật khẩu mới được băm SHA-256 trước khi lưu.

- **File chính:** `server.c` (278 dòng), `client.c` (143 dòng), `Makefile`, `account.txt`
- **Ngày trong file:** 17/10/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # server: -lcrypto ; client: không cần lib ngoài
./server 5500
./client 127.0.0.1 5500
```

Lưu ý theo README gốc: tắt unicode và gõ tiếng Anh khi nhập.

## Dữ liệu: `account.txt`

Mỗi dòng một tài khoản, các trường cách nhau bằng dấu cách:

```
username password status
```

`status`: `1` = active, `0` = blocked/chưa sẵn sàng. Dữ liệu mẫu đi kèm:

```
hust hust123 1
soict soict123 0
haianhant haianh04 0
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Giao thức (UDP, từng message là một datagram text)

Server chỉ giữ **một session tại một thời điểm** (theo địa chỉ IP + port của
client — client khác đến thì session cũ bị reset). Trình tự:

**1. Gửi username:**

| Server trả về | Nghĩa |
|---|---|
| `Account not found` | Không có username này |
| `Account not ready` | Tài khoản có `status = 0` |
| `Insert password` | Username hợp lệ, mời nhập mật khẩu |

**2. Gửi password:**

- Đúng → `OK`, đăng nhập thành công.
- Sai → `Not OK`. Sai **3 lần** → tài khoản bị khóa (`status = 0`,
  ghi lại `account.txt`) và server trả `Account is blocked`.
- Server chấp nhận cả 2 dạng mật khẩu lưu trong file: plaintext (so sánh trực
  tiếp) và SHA-256 hex 64 ký tự (băm mật khẩu client gửi rồi so sánh).

**3. Sau khi đăng nhập:**

- Gửi một chuỗi **chỉ gồm chữ và số** → server băm SHA-256, **ghi đè mật khẩu
  của tài khoản đó bằng chuỗi hex** trong `account.txt`, rồi trả về chuỗi hex đó.
  (Lần đăng nhập sau phải dùng mật khẩu mới — lúc này là dạng hex — hoặc chuỗi
  gốc đã băm trùng.)
- Gửi chuỗi chứa ký tự khác (khoảng trắng, ký tự đặc biệt…) → `Error`.
- Gửi `bye` → `Goodbye <username>`, đăng xuất.

Client đặt timeout nhận 10 s (`SO_RCVTIMEO`) và thoát khi nhập username rỗng.

## Kiến thức học được

- **Socket UDP:** tạo socket `SOCK_DGRAM`, `bind` cổng, gửi/nhận datagram bằng
  `sendto()` / `recvfrom()` kèm địa chỉ người gửi; khác TCP ở chỗ không có
  kết nối, mỗi message là một datagram độc lập.
- **Máy trạng thái (state machine):** server theo dõi phiên theo cặp IP + port
  của client — chưa đăng nhập thì xử lý username, rồi password, rồi mới xử lý
  lệnh đổi mật khẩu; client khác đến thì session cũ bị reset.
- **Xác thực & khóa tài khoản:** kiểm tra username tồn tại, tài khoản active,
  đếm số lần sai mật khẩu và khóa tài khoản sau 3 lần sai, ghi lại `account.txt`.
- **Băm mật khẩu SHA-256:** dùng OpenSSL (`SHA256()`) để băm mật khẩu mới thành
  chuỗi hex 64 ký tự trước khi lưu; server chấp nhận cả mật khẩu plaintext cũ
  và dạng hex (băm rồi so sánh) để tương thích dữ liệu mẫu.
- **Timeout socket:** đặt `SO_RCVTIMEO` ở client để `recvfrom()` không treo
  vô hạn khi server không trả lời.
