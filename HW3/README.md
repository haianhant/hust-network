# HW3 — DNS Resolver + VirusTotal + Web Crawler

Chương trình dòng lệnh nhận **một** đối số là tên miền hoặc địa chỉ IPv4,
phân giải DNS, tra cứu ngược, kiểm tra uy tín trên VirusTotal rồi crawl trang
chủ của tên miền đó, xuất link / text / video ra file CSV.

- **File chính:** `resolver.c` (573 dòng), `Makefile`, `run.sh`
- **Ngày trong file:** 03/10/2025

## Cách dùng

```bash
make
./resolver google.com
./resolver 142.250.72.14
# hoặc dùng script (tự nạp .env rồi build + chạy):
./run.sh google.com
```

## Luồng xử lý

**1. Đầu vào là IPv4** (kiểm tra chặt bằng `is_valid_ipv4()`: đủ 4 phần 0–255,
không cho số 0 ở đầu như `01`):

- Tra cứu ngược bằng `gethostbyaddr()`, in `Official name:` và các `Alias name:`.
- Gọi VirusTotal API cho IP đó.
- Không tìm thấy thì in `Not found information`.

**2. Đầu vào là tên miền:**

- Phân giải bằng `getaddrinfo()` (chỉ IPv4, `AF_INET`), khử trùng lặp.
  In `Official IP:` (IP đầu tiên) rồi `Alias IP:` (các IP còn lại).
- Gọi VirusTotal API cho tên miền đó.
- Crawl trang chủ: thử `https://<domain>` trước, thất bại thì `http://<domain>`,
  rồi ghi 3 file CSV (xem dưới).
- Chuỗi chỉ gồm chữ số và dấu chấm nhưng **không** phải IPv4 hợp lệ
  (ví dụ `1.2.3`) thì in `Not found information` — tránh `getaddrinfo()`
  hiểu nhầm kiểu `inet_aton` cũ (`1.2.3` → `1.2.0.3`).

**3. Kiểm tra VirusTotal** (file `resolver.c`, hàm `vt_check()` / `vt_fetch_json()`):

- Cần biến môi trường `VT_API_KEY` (xem `.env.example`, copy thành `.env` rồi điền key).
  **Không có key thì bỏ qua bước này trong im lặng**, chương trình vẫn chạy tiếp.
- Gọi `https://www.virustotal.com/api/v3/domains/<domain>` hoặc
  `/ip_addresses/<ip>` bằng libcurl, header `x-apikey: ...`, timeout 15 s.
- In tóm tắt: `VirusTotal: harmless=… suspicious=… malicious=… undetected=… timeout=…`
  (lấy từ `data.attributes.last_analysis_stats` trong JSON, parse bằng json-c).

**4. Crawl & xuất CSV** (hàm `crawl_and_save()`):

- Tải HTML bằng libcurl (theo redirect, timeout 20 s).
- `links.csv`: mọi `href=` → URL tuyệt đối (nối với URL gốc, xử lý cả `//...`
  và đường dẫn tương đối), khử trùng, sắp xếp.
- `videos.csv`: link YouTube (`youtube.com/watch`, `youtu.be/`) và thẻ
  `<video src="...">`.
- `text.csv`: bỏ thẻ `<script>` / `<style>`, strip tag HTML, tách theo dòng,
  trim và khử trùng.
- Cả 3 file đều có 1 dòng header (`link` / `video` / `text`). Nếu tải trang
  thất bại thì vẫn tạo 3 file chỉ có header.

## File dữ liệu mẫu đi kèm

`links.csv` và `videos.csv` là kết quả crawl `google.com` lúc làm bài
(30 link, phần lớn là các dịch vụ Google `.google.com.vn`).
`videos.csv` chỉ có header vì trang chủ Google không có link YouTube/`video`.

`text.csv` **không** đưa lên repo: file gốc bị lỗi encoding (ISO-8859,
lẫn byte không phải UTF-8, nhiều ký tự tiếng Việt/Trung hiện dạng `&#...;`
hoặc mojibake như `ch�nh`, `ki&#7871;m`) nên không push được dưới dạng text.

## Build

```bash
sudo apt-get install -y build-essential libcurl4-openssl-dev libjson-c-dev
make          # gcc -Wall -Wextra -O2 -std=c11 -o resolver resolver.c -lcurl -ljson-c
```

`.env` đã có trong `.gitignore` của thư mục này nên key thật không bị commit nhầm.
Chỉ commit `.env.example`:

```
VT_API_KEY=<your key>
```
