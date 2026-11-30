# HUST — Network Programming (IT4062)

Bài tập lập trình mạng, môn **IT4062 — Network Programming**, trường Đại học Bách khoa Hà Nội (HUST).
Code C (socket Berkeley, TCP/UDP), làm trong học kỳ 2025.1, các tuần 1–8.

- **Tác giả:** Nguyễn Hữu Hoàng Hải Anh — MSSV **20226010**
- **Ngôn ngữ:** C (C99/C11), `gcc`, `make`
- **Repo:** https://github.com/haianhant/hust-network

Repo này lưu trữ để các em khóa sau tham khảo cách tổ chức bài tập, giao thức tự định nghĩa
và cách test. Code giữ nguyên như lúc nộp bài, chỉ thêm README mô tả.

## Danh sách bài tập

| Thư mục | Tuần / ngày | Nội dung chính |
|---|---|---|
| [HW1](HW1/) | HW1, 19/09/2025 | Quản lý tài khoản bằng linked list, đọc/ghi `user.txt` (chưa có mạng — bài khởi động) |
| [HW3](HW3/) | HW3, 03/10/2025 | DNS resolver: phân giải tên miền ↔ IPv4, tra cứu ngược, kiểm tra VirusTotal, crawl link/text/video của trang web ra CSV |
| [HW5](HW5/) | Tuần 5, 17/10/2025 | UDP server/client: đăng nhập, đổi mật khẩu, mật khẩu mới lưu dạng SHA-256 |
| [HW6](HW6/) | Tuần 6, 24/10/2025 | TCP: giao thức nhị phân tự định nghĩa, gửi chuỗi / file text / ảnh, kiểm tra MD5 |
| [HW7](HW7/) | Tuần 7, 31/10/2025 | TCP: đăng nhập bằng gói tin có cấu trúc, gửi file lớn (>10 MB) có checksum SHA-256 |
| [HW8](HW8/) | Tuần 8, 07/11/2025 | TCP đa client với `select()`: chat nhiều người + gửi file mã hóa Vernam (XOR, khóa = MSSV) |

> Chưa có HW2 và HW4 trong đợt đẩy này — sẽ bổ sung sau nếu còn file.

Mỗi thư mục có README riêng mô tả chi tiết: giao thức, định dạng gói tin, cách build/chạy,
file dữ liệu mẫu và kết quả chạy thử.

## Cách build chung

```bash
sudo apt-get install -y build-essential libssl-dev libcurl4-openssl-dev libjson-c-dev
cd HW1   # hoặc HW3, HW5, HW6, HW7, HW8
make
```

Từng bài cần thư viện khác nhau, xem README trong thư mục đó. HW3 cần thêm
`libcurl4-openssl-dev` và `libjson-c-dev`; HW5–HW7 cần `libssl-dev`; HW1 và HW8
chỉ cần `build-essential`.

Chạy thử nhanh (mỗi bài một terminal):

```bash
# Ví dụ HW5 (UDP), HW6/HW7/HW8 (TCP) đều theo mẫu này:
./server 5500
./client 127.0.0.1 5500
```

## Những gì KHÔNG có trong repo (và vì sao)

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
- **File `text.csv` của HW3:** output crawl bị lỗi encoding (ISO-8859, lẫn ký tự
  không phải UTF-8) nên không đưa lên; `links.csv` (mẫu) vẫn giữ lại.

## Lưu ý khi tham khảo

- **Mật khẩu trong `user.txt` / `account.txt` chỉ là tài khoản mẫu của bài tập**
  (ví dụ `hust` / `hust123`), không phải mật khẩu thật. Đừng dùng lại các mật khẩu
  này ở đâu khác; khi chạy thử nên đổi mật khẩu mẫu trước.
- Code bài tập ưu tiên rõ ràng, dễ đọc hơn là an toàn/bền vững: mật khẩu lưu
  plaintext trong file, không mã hóa đường truyền (trừ HW8 mã hóa Vernam XOR
  để minh họa), server HW5 chỉ phục vụ 1 client tại một thời điểm, HW6/HW7
  phục vụ tuần tự từng client. Đừng dùng nguyên trạng cho hệ thống thật.
- Trong HW1, hàm `binarySearch()` thực chất duyệt tuyến tính trên mảng đã sắp xếp,
  không phải tìm kiếm nhị phân — tên hàm giữ nguyên theo code gốc.
