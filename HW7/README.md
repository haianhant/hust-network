# HW7 — TCP: đăng nhập có cấu trúc + gửi file lớn có checksum SHA-256

Nâng cấp từ HW6: thêm bước đăng nhập bằng gói tin có cấu trúc, và mỗi file gửi
đi đều kèm checksum SHA-256 để server xác thực toàn vẹn trước khi trả ACK.
Bài test gửi file **>10 MB** (text và ảnh).

- **File chính:** `server.c` (282 dòng), `client.c` (213 dòng), `Makefile`, `account.txt`
- **Ngày trong file:** 31/10/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # cả server và client đều -lcrypto (SHA-256)
./server 5500
./client 127.0.0.1 5500
```

## Dữ liệu: `account.txt`

Giống HW5, mỗi dòng `username password status` cách nhau bằng dấu cách.
Dữ liệu mẫu đi kèm (mật khẩu lưu **plaintext** ở bài này):

```
hust hust123 1
soict soict123 0
blocked user123 0
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Giao thức (TCP, header 24 byte)

```
type     : uint32, network byte order
name_len : uint32, network byte order
data_len : uint64, network byte order
algo     : uint32 (0 = NONE, 1 = SHA256)
reserved : uint32
```

| `type` | Nghĩa |
|---|---|
| 1 | `CTRL_LOGIN_REQ` — payload: `ulen(2) \| plen(2) \| username \| password` |
| 2 | `CTRL_LOGIN_RESP` — payload: `code(4) \| msg_len(2) \| msg` |
| 3 | `DATA_FILE_TEXT` — file text, kèm checksum |
| 4 | `DATA_FILE_IMAGE` — file ảnh, kèm checksum |
| 5 | `DATA_ACK` — payload: `code(4) \| msg_len(2) \| msg` |

**Đăng nhập** (chưa đăng nhập mà gửi loại khác thì server trả `Please login first`):

| `code` | `msg` | Nghĩa |
|---|---|---|
| 0 | `OK` | Đăng nhập thành công |
| 1 | `Account not found` | Không có username này |
| 2 | `Account not ready` | Tài khoản có `status = 0` |
| 3 | `Not OK` / `Bad login payload` / `Bad lengths` | Sai mật khẩu hoặc gói tin lỗi |
| 4 | `Account is blocked` | Sai mật khẩu 3 lần → khóa tài khoản, ghi lại `account.txt` |

**Gửi file** (chỉ sau khi đăng nhập): sau header là tên file (`name_len` byte),
rồi `checksum_len(4)` + checksum SHA-256 (32 byte), rồi nội dung file
(`data_len` byte). Server vừa nhận vừa tính SHA-256, so với checksum client gửi:

- Khớp → `DATA_ACK` với `code = 0`, `msg = OK`, file lưu thành `recv_<tên file>`.
- Lệch → `code = 1`, `msg = Checksum mismatch` (file vẫn được lưu).

## Client (menu sau khi đăng nhập)

```
1. Send IMAGE file (>10MB)
2. Send TEXT file (>10MB)
3. Quit
```

Nhập đường dẫn file khi được hỏi. Client tự tính SHA-256 của file trước khi gửi.

## File test lớn (không có trong repo)

File test lúc làm bài: `bigtext.txt` 11.534.334 byte (bài văn về Vạn Lý Trường Thành
lặp lại) và `bigImage.JPEG` 1.788.618 byte. Hai file này **dùng chung với HW8**,
nặng và trùng lặp nên không đưa lên repo. Để test, dùng bất kỳ file text/ảnh
nào >10 MB là được; file server nhận được sẽ lưu thành `recv_bigtext.txt` /
`recv_bigImage.JPEG`.

## Kiến thức học được

- **Thiết kế giao thức có cấu trúc:** header 24 byte gồm `type` (4) +
  `name_len` (4) + `data_len` (8) + `algo` (4) + `reserved` (4); tách riêng
  gói điều khiển (login request/response, ACK) với gói dữ liệu (file text/ảnh).
- **Mã phản hồi (response code):** login trả code 0 (OK), 1 (không tìm thấy),
  2 (tài khoản chưa sẵn sàng), 3 (sai mật khẩu / gói tin lỗi), 4 (bị khóa);
  client đọc code để quyết định tiếp tục hay dừng.
- **Xác thực toàn vẹn file:** client tính SHA-256 của file trước khi gửi và
  gửi kèm checksum; server vừa nhận vừa tính SHA-256 theo luồng (streaming
  hash với `SHA256_Init`/`Update`/`Final`) rồi so sánh, trả ACK `OK` hoặc
  `Checksum mismatch`.
- **Truyền file lớn:** đọc/ghi file theo chunk 8 KB, không nạp cả file
  (>10 MB) vào RAM; dùng `data_len` 64-bit để mô tả kích thước file.
- **Quản lý phiên đăng nhập:** server chỉ xử lý file sau khi client đăng nhập
  thành công; sai mật khẩu 3 lần thì khóa tài khoản và ghi lại `account.txt`.
