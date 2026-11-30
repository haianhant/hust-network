# HW11 — Chat TCP: Signal-Driven I/O (SIGIO)

Vẫn hệ thống chat mã hóa như HW10, nhưng server đổi sang mô hình
**Signal-Driven I/O**: dùng tín hiệu `SIGIO` để biết khi nào có kết nối mới
hoặc dữ liệu đến, thay cho `select()` hay thread/fork.

- **File chính:** `server.c` (223 dòng), `client.c` (198 dòng),
  `common.h` (136 dòng, dùng chung), `Makefile`, `account.txt`
- **Ngày trong file:** 19/12/2025

## Build & chạy

```bash
sudo apt-get install -y build-essential libssl-dev
make          # gcc -Wall -O2, LIBS = -lcrypto -lpthread
./server 5500
./client 127.0.0.1 5500
```

## Dữ liệu: `account.txt`

```
haianhant:haianhant
soict:soict
hust:hust
tongvan:tongvan
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Mô hình Signal-Driven I/O (server)

```
  listen socket: O_ASYNC + O_NONBLOCK + F_SETOWN(server pid)
  main loop: pause()  ──▶ SIGIO ──▶ sigio_handler()
                                        ├─ accept() trong vòng lặp (non-blocking)
                                        └─ poll từng client: recv(MSG_PEEK | MSG_DONTWAIT)
```

- `set_async_socket(sock, nonblock)`: luôn bật `O_ASYNC` và đặt chủ sở hữu
  socket là PID của server (`F_SETOWN`), để kernel gửi `SIGIO` khi socket
  sẵn sàng đọc/ghi. Listening socket để `O_NONBLOCK`, client socket để
  blocking.
- Vòng lặp chính của server chỉ có `pause()` — ngủ cho đến khi có tín hiệu.
  Mọi việc xử lý nằm trong `sigio_handler()`:
  1. **Kết nối mới:** `accept()` trong vòng lặp (vì listen socket
     non-blocking nên hết kết nối chờ thì `accept` trả lỗi và dừng).
  2. **Dữ liệu client:** với mỗi client, "ngó" bằng
     `recv(..., MSG_PEEK | MSG_DONTWAIT)` — trả `0` là client đã ngắt (FIN),
     trả `EAGAIN` là chưa có dữ liệu (bỏ qua), có dữ liệu thì gọi
     `recv_frame()` (blocking) để đọc trọn vẹn frame. Cách này sửa lỗi
     "mất tin" do đọc thiếu ở các bản thử trước (ghi chú trong code).
- Tối đa 32 client. Đăng ký **tự động đăng nhập luôn**
  (`OK:Registered` xong là vào chat ngay, khác HW9/HW10).
- Broadcast và mã hóa lại theo người nhận giống HW9/HW10 (AES-256-CBC +
  SHA-256 hash, `common.h` dùng chung với HW10, chỉ khác `MAX_MSG_SIZE`
  ghi chú 15 MB).
- File: server lưu vào `recv_files/<user>_<epoch>_<tên file>` (giống HW9).

## Client

- Menu giống HW10 (1. Chat text, 2. Gửi file, 3. Thoát), thread nhận tin
  chạy ngầm, cảnh báo khi sai hash.
- **Khác HW10:** khi nhận được file, client **tự động lưu file về máy mình**
  thành `download_<epoch>_<tên file>` (HW10 chỉ in thông báo, file chỉ lưu
  ở server).

## File test mẫu

`Image.JPEG` (1.788.618 byte, ảnh 3840×5120): ảnh test dùng chung với
HW7/HW8/HW9. Trong zip gốc có cả bản client đã tự lưu
(`download_1766131778_Image.JPEG`) và bản server lưu
(`recv_files/haianhant_1766131778_Image.JPEG`) — cả hai đều là ảnh gốc,
chứng minh file đi trọn vẹn qua hệ thống mã hóa. Ảnh và các file
`download_*` / `recv_*` là file nhị phân / sinh ra khi chạy nên **không**
đưa lên repo.

## Kiến thức học được

- **Signal-Driven I/O:** bật `O_ASYNC` + `F_SETOWN` để kernel báo `SIGIO`
  khi socket sẵn sàng, thay cho việc poll/`select()` liên tục; vòng lặp chính
  chỉ `pause()` chờ tín hiệu.
- **Non-blocking vs blocking:** listening socket non-blocking để `accept()`
  trong vòng lặp không treo; client socket giữ blocking để `recv_frame()`
  đợi đủ dữ liệu.
- **Poll không chặn bằng `MSG_PEEK | MSG_DONTWAIT`:** "ngó" 4 byte độ dài
  mà không lấy dữ liệu ra khỏi buffer, phân biệt client ngắt kết nối (trả 0),
  chưa có dữ liệu (`EAGAIN`) và có dữ liệu thật.
- **Hạn chế của signal handler:** mọi xử lý (accept, đọc frame, giải mã,
  broadcast, ghi file) đều chạy trong handler — cần hiểu rằng handler chạy
  bất đồng bộ và code trong đó phải cẩn thận với hàm không an toàn với tín hiệu.
- **Tái sử dụng `common.h`:** cùng một bộ frame/khóa/mã hóa dùng cho cả 3 bài
  HW10–HW12 (chỉ khác mô hình I/O ở server), thấy rõ lợi ích của việc tách
  code dùng chung.
