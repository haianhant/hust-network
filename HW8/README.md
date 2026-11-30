# HW8 — TCP đa client với `select()`: chat + gửi file mã hóa Vernam

Bài tổng hợp: server đa client dùng `select()`, vừa chat nhiều người vừa gửi
file text/ảnh; nội dung file được mã hóa **Vernam (XOR với khóa lặp)** trước
khi gửi, khóa là MSSV `20226010`.

- **File chính:** `server.c` (382 dòng), `client.c` (436 dòng), `Makefile`, `account.txt`
- **Ngày trong file:** 07/11/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential
make          # không cần thư viện ngoài
./server 5500
./client 127.0.0.1 5500     # mở nhiều client để chat với nhau
```

## Dữ liệu: `account.txt`

Mỗi dòng `username password status` cách nhau bằng dấu cách:

```
hust hust123 1
soict soict123 1
blocked user123 0
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Giao thức (TCP, header 8 byte)

```
type   : uint32, network byte order
length : uint32, network byte order (độ dài payload)
```

| `type` | Nghĩa | Payload |
|---|---|---|
| 1 | `LOGIN_REQ` | `ulen(2) \| plen(2) \| username \| password` |
| 2 | `LOGIN_RESP` | `code(4) \| msg_len(2) \| msg` |
| 3 | `CHAT` | `text_len(4) \| text` (client → server); server broadcast lại dạng `sender_len(2) \| text_len(4) \| sender \| text` |
| 4 | `FILE_TEXT` | `name_len(4) \| name \| size(8) \| nội dung ĐÃ MÃ HÓA` |
| 5 | `FILE_IMAGE` | như trên, cho file ảnh |
| 6 | `DATA_ACK` | `code(4) \| msg_len(2) \| msg` |
| 7 | `LOGOUT` | (không payload) |
| 8 | `LOGOUT_RESP` | `code(4) \| msg_len(2) \| msg` |

**Đăng nhập** — `code`: `0` OK, `1` Account not found, `2` Account is blocked,
`3` Not OK. Sai mật khẩu 3 lần thì khóa tài khoản và ghi lại `account.txt`.
Một tài khoản đang đăng nhập ở client khác thì đăng nhập tiếp sẽ bị từ chối
(`Already logged in`).

**Chat:** server dùng `select()` theo dõi listening socket + toàn bộ client
( tối đa `FD_SETSIZE`), tin nhắn của một client được broadcast cho **mọi
client khác đã đăng nhập**. Server in `[CHAT] <user>: <tin nhắn>` ra console.

**Gửi file:** client XOR từng byte nội dung với khóa `20226010` lặp lại
(`buf[i] ^= key[i % 8]`) rồi mới gửi. Server XOR lại bằng cùng khóa để giải mã,
lưu thành `recv_<tên file>` (chỉ lấy basename, bỏ đường dẫn), rồi trả ACK.
File text thì server in nội dung đã giải mã ra console; file ảnh thì mở bằng
`xdg-open`.

**Minh chứng mã hóa:** cả client và server đều log ra stderr 16 byte đầu
trước/sau XOR (hexdump) với tiền tố `[Vernam]`; client in thêm bảng debug chi
tiết: từng byte khóa (hex + bit), và mapping `Plain -> Key -> Cipher` cho 16
byte đầu. Đây chỉ là minh họa cho bài tập — XOR với khóa ngắn lặp lại **không
phải mã hóa an toàn** cho dữ liệu thật.

## Client (dùng `select()` cho cả stdin và socket)

Sau khi đăng nhập, client vừa nhận chat từ server vừa đọc lệnh từ bàn phím.
Lệnh dạng số:

```
1 <path>   - gửi file text
2 <path>   - gửi file ảnh
3 <tin nhắn> - chat
4          - đăng nhập lại
5          - logout và thoát
```

## File test lớn (không có trong repo)

Dùng chung đúng bộ file test của HW7: `bigtext.txt` 11.534.334 byte và
`bigImage.JPEG` 1.788.618 byte. Không đưa lên repo vì nặng và trùng lặp;
để test, dùng bất kỳ file text/ảnh nào >10 MB là được.

## Kiến thức học được

- **I/O đa kênh với `select()`:** theo dõi đồng thời listening socket, stdin
  và toàn bộ client socket trong một vòng lặp duy nhất; hiểu `fd_set`,
  `FD_SET`/`FD_ISSET`/`FD_CLR` và `fdmax` — nền tảng của mô hình event loop,
  thay cho việc tạo một thread/process cho mỗi client.
- **Server đa client:** quản lý mảng client (tối đa `FD_SETSIZE`), thêm client
  mới khi `accept`, dọn dẹp khi client ngắt kết nối; ngăn một tài khoản đăng
  nhập 2 lần cùng lúc.
- **Chat broadcast:** tin nhắn của một client được server chuyển tiếp cho mọi
  client khác đã đăng nhập; định dạng payload gồm độ dài tên người gửi +
  độ dài tin nhắn + nội dung.
- **Mã hóa Vernam (XOR):** mã hóa từng byte nội dung file bằng XOR với khóa
  lặp `20226010` (MSSV); giải mã bằng chính phép XOR đó ở server; hiểu rõ
  XOR với khóa ngắn lặp lại chỉ mang tính minh họa, không an toàn cho dữ liệu thật.
- **Debug mã hóa bằng hexdump:** in 16 byte đầu trước/sau XOR (dạng hex và
  dạng bit) ở cả client và server để minh chứng quá trình mã hóa/giải mã.
- **Client bất đồng bộ:** client cũng dùng `select()` để vừa đọc lệnh từ bàn
  phím vừa nhận tin nhắn chat từ server mà không bị chặn ở một phía.
