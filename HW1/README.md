# HW1 — User Management (linked list, chưa có mạng)

Bài khởi động: quản lý tài khoản bằng danh sách liên kết đơn, đọc/ghi file.
Chưa dùng socket — làm nền cho các bài client/server sau (HW5, HW7, HW8 dùng lại
mô hình tài khoản + khóa sau 3 lần sai mật khẩu này).

- **File chính:** `user_management.c` (348 dòng), `Makefile`, `user.txt`
- **Ngày trong file:** 19/09/2025

## Dữ liệu: `user.txt`

Mỗi dòng một tài khoản, định dạng:

```
username:password:status:score
```

`status`: `1` = active, `0` = blocked. Dữ liệu mẫu đi kèm:

```
it4062:123456:1:11
hust:hust:1:10
soict:soictfit:1:8
Hust:hust123:1:4
Hedspi:hedpsi2016:0:10
```

> Mật khẩu trên là tài khoản mẫu của bài tập, không phải mật khẩu thật.

## Chức năng (menu 1–4, nhập khác để thoát)

| Lựa chọn | Việc làm |
|---|---|
| 1. Register | Nhập username/password/score. Trùng username thì báo `Account existed`. Tài khoản mới có `status = 1`, lưu ngay vào `user.txt` |
| 2. Sign in | Nhập username rồi password. Sai 3 lần thì khóa tài khoản (`status = 0`) và lưu file. Tài khoản đã bị khóa thì báo `Account is blocked` |
| 3. Search | **Phải đăng nhập trước** (`You must sign in first`). Tìm theo username, in `Account is active` hoặc `Account is blocked` |
| 4. Sort | Sắp xếp theo điểm tăng dần bằng Bubble Sort, in danh sách `username:score`, rồi in các user có điểm > 5 |

Chi tiết cài đặt:

- Danh sách liên kết đơn (`struct User { username, password, status, score, next }`),
  thêm node mới vào đầu list, giải phóng bằng `freeUserList()` khi thoát.
- `loadUsersFromFile()` / `saveUsersToFile()` đọc/ghi toàn bộ list ra `user.txt`
  mỗi lần thay đổi (đăng ký, khóa tài khoản).
- `bubbleSort()` hoán đổi dữ liệu của node (không đổi con trỏ `next`).
- Hàm `binarySearch()` tên vậy nhưng thực chất chuyển list sang mảng rồi
  **duyệt tuyến tính** in các user có `score > 5` — không phải tìm kiếm nhị phân.

## Build & chạy

```bash
make          # gcc -Wall -Wextra -std=c99 -pedantic -o user_management user_management.c
./user_management
# hoặc:
make run
make clean    # xóa binary
make zip      # clean rồi zip lại *.c *.txt Makefile
```

Không cần thư viện ngoài, chỉ cần `gcc` + `make`.

## Kiến thức học được

- **Danh sách liên kết đơn:** định nghĩa `struct User` với con trỏ `next`,
  thêm node vào đầu list, duyệt list để tìm kiếm, giải phóng toàn bộ list
  bằng `freeUserList()` khi thoát chương trình.
- **Quản lý bộ nhớ động:** cấp phát từng node bằng `malloc`, kiểm tra cấp phát
  thất bại, `free` đúng lúc để không rò rỉ bộ nhớ.
- **Đọc/ghi file text:** mở file bằng `fopen`, đọc từng dòng bằng `fgets`,
  parse dòng `username:password:status:score` bằng `sscanf` với `%[^:]`,
  ghi lại toàn bộ list bằng `fprintf` mỗi lần dữ liệu thay đổi.
- **Thuật toán sắp xếp:** Bubble Sort sắp xếp node theo điểm tăng dần bằng cách
  hoán đổi dữ liệu của node (không đổi con trỏ `next`).
- **Logic nghiệp vụ:** kiểm tra trùng username khi đăng ký, khóa tài khoản sau
  3 lần nhập sai mật khẩu, yêu cầu đăng nhập trước khi tìm kiếm.
