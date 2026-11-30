# HW12 — Chat TCP: `select()` + ACK xác nhận đã nhận (bản tổng hợp)

Bài cuối cùng của môn, tổng hợp lại toàn bộ: server **`select()` đơn luồng**,
chat + gửi file mã hóa AES-256-CBC, thêm **cơ chế ACK** (xác nhận đã nhận tin
và đã lưu file), client có **máy trạng thái (state machine)** và giao diện
menu trang trí bằng ký tự khung + emoji. Code được comment chi tiết từng hàm
(586 dòng server, 520 dòng client).

- **File chính:** `server.c` (586 dòng), `client.c` (520 dòng), `Makefile`,
  `account.txt`
- **Ngày trong file:** 16/01/2026

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # gcc -Wall -g, LDFLAGS = -lssl -lcrypto
./server 5500
./client 127.0.0.1 5500
```

## Dữ liệu: `account.txt`

```
haianhant:haianhant
soict:soict
hust:hust
tongvan:tongvan
bao:bao123
bao1:bao123
bao2:bao123
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Server: `select()` đơn luồng

- Một vòng lặp duy nhất: `select()` theo dõi listening socket + mọi client
  socket (`master_set` / `read_set`, `max_fd`). Có kết nối mới thì `accept`
  và thêm vào `master_set`; có dữ liệu thì gọi `handle_client_data()`.
- Client được lưu trong mảng `clients[FD_SETSIZE]`, **index chính là số fd**
  để truy cập O(1); khi `handle_client_data()` đóng socket thì dùng
  `fstat` + `EBADF` để phát hiện và xóa khỏi `master_set`.
- Không dùng thread, fork hay signal như HW9–HW11 — toàn bộ xử lý tuần tự
  trong một process, dễ suy luận và debug nhất trong 4 mô hình.

## Giao thức & cơ chế ACK

- Frame và mã hóa giống HW9: prefix độ dài 4 byte, PBKDF2-HMAC-SHA256
  (10.000 vòng, salt = username) → khóa AES-256-CBC 32 byte, IV ngẫu nhiên.
  (Bài này **không** nối SHA-256 hash như HW10/HW11 — toàn vẹn dựa vào
  padding của AES-CBC.)
- Lệnh điều khiển: `REGISTER:user:pass` / `LOGIN:user:pass`. Lưu ý trong code
  gốc: REGISTER **không kiểm tra trùng** mà ghi thêm dòng mới vào
  `account.txt` (ghi chú "giản lược check trùng") — đăng ký 2 lần cùng tên
  sẽ tạo 2 dòng giống nhau.
- Tin mã hóa: `ENCMSG|<user>|` + IV + ciphertext. Server giải mã bằng khóa
  người gửi rồi:
  - **Chat thường:** broadcast cho mọi client khác đang online
    (`send_to_user` mã hóa lại bằng khóa từng người nhận), rồi gửi ACK về
    cho người gửi: `Your message was delivered to all users`.
  - **File (`FILE|<tên>|` + dữ liệu):** lưu vào `recv_files/<basename>`,
    lấy basename và từ chối tên chứa `..` để chống directory traversal,
    gửi ACK `Your file '...' saved on server (... bytes)`, rồi forward file
    cho các client khác.
  - **ACK từ client:** khi nhận được tin, client tự gửi lại
    `ACK_RECEIVED|<người gửi gốc>`, server forward cho người gửi gốc câu
    `Your message/file was delivered.` — thành một vòng xác nhận hai chiều.
- Frame ACK có header `ACK|<sender>|` thay vì `MSG|<sender>|` để client
  phân biệt và hiển thị dạng `[SYSTEM]`.

## Client: state machine + `select()`

- Ba trạng thái: `STATE_MENU` (chọn 1/2), `STATE_CHAT` (nhập tin nhắn),
  `STATE_FILE_PATH` (nhập đường dẫn file); gõ `CANCEL` để quay về menu.
- Vòng lặp chính dùng `select()` theo dõi đồng thời **stdin và socket**:
  có tin từ server thì giải mã + hiển thị, có phím bấm thì xử lý theo trạng
  thái hiện tại — không cần thread nhận riêng như HW9–HW11.
- Hiển thị: menu khung ký tự + emoji, tin đến thì xóa dòng đang nhập dở bằng
  mã ANSI (`\r\x1b[K`) rồi in lại prompt; nhận file thì chỉ thông báo
  (file đã lưu ở server, client không tự lưu như HW11).
- Gửi file: đọc toàn bộ file, prefix `FILE|<basename>|`, mã hóa rồi gửi.

## File test mẫu

`NoteBook_Video.mp4` (12.534.720 byte, ~12 MB) — cùng video test với HW10,
trong zip gốc có cả bản server đã nhận (`recv_files/NoteBook_Video.mp4`).
Video và bản `recv_*` là file nhị phân / sinh ra khi chạy nên **không** đưa
lên repo.

## Kiến thức học được

- **I/O multiplexing với `select()` (đơn luồng):** `fd_set`, `master_set` /
  `read_set` (phải copy vì `select` sửa set), `max_fd`, duyệt fd và phân
  biệt listening socket với client socket — mô hình kinh điển trước khi có
  `epoll`/`kqueue`.
- **Đánh index client bằng fd:** mảng `clients[FD_SETSIZE]` truy cập O(1)
  theo số fd, phát hiện socket đã đóng bằng `fstat` + `EBADF`.
- **Cơ chế ACK / xác nhận:** thiết kế vòng đời tin nhắn đầy đủ — gửi →
  server nhận → broadcast/lưu file → ACK cho người gửi → người nhận báo
  `ACK_RECEIVED` → server forward xác nhận về người gửi gốc.
- **An toàn tên file:** lấy basename, từ chối `..` để chống directory
  traversal khi lưu file từ client gửi lên.
- **State machine ở client:** tách rõ trạng thái MENU / CHAT / FILE_PATH,
  mỗi trạng thái chỉ nhận đúng loại input của nó, `CANCEL` để quay lại.
- **Xử lý đồng thời stdin + socket bằng `select()`:** không cần thread,
  vẫn vừa nhập lệnh vừa nhận tin nhắn đến; dùng mã ANSI để vẽ lại prompt
  khi tin nhắn đến giữa lúc đang nhập.
- **So sánh 4 mô hình đa client:** thread-per-client (HW9), fork + pipe +
  select (HW10), signal-driven I/O (HW11), select đơn luồng (HW12) — cùng
  một bài toán chat mã hóa, bốn cách tổ chức khác nhau.
