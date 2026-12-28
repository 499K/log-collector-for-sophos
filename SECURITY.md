# Bảo mật

## Báo lỗ hổng

Gửi báo cáo riêng [tại đây](https://github.com/499K/log-collector-for-sophos/security/advisories/new), đừng mở issue công khai. Ghi phiên bản, cách tái hiện và ảnh hưởng. **Đừng gửi log thật, file `.env` hay secret**, kể cả trong file của `diagnose.sh`.

Chỉ phiên bản mới nhất nhận bản vá. Lỗ hổng của Vector hoặc sản phẩm Sophos thì báo cho nhà phát triển của sản phẩm đó.

## Chạy an toàn

- **Cổng:** chỉ mở 443 cho mạng nội bộ hoặc VPN, 514 và 6514 cho IP của các Firewall. Docker bỏ qua quy tắc của `ufw`, nên hãy chặn ở firewall mạng hoặc chain `DOCKER-USER`.
- **File `.env`:** ai có `ADMIN_TOKEN` thì chiếm được quyền Admin. Giữ kín như mật khẩu root.
- **Tài khoản:** cấp quyền **Viewer** cho người chỉ cần xem. Viewer không sửa được cấu hình và không xem được mẫu log.
- **File backup:** chứa toàn bộ secret. Đặt mật khẩu mạnh và cất ngoài máy chủ.
- **Amazon S3:** chỉ cấp quyền `s3:PutObject`, xem [Chuẩn bị Amazon S3](docs/aws-s3.md).
- **Sophos Central:** dùng credential cấp tenant, chỉ có quyền đọc.
- **Theo dõi container:** bật thì có thêm một container đọc Docker socket. Không cần thì để tắt.
- **Cập nhật:** chạy `sudo ./security_patch.sh` định kỳ.

## App tự bảo vệ những gì

- Mã hoá secret trong `app-data/state.json` và file backup bằng AES-256-GCM.
- Chỉ lưu hash của mật khẩu (scrypt). Nhập sai 5 lần thì phải chờ 1 phút.
- Kiểm tra quyền ở máy chủ cho từng yêu cầu. Phiên đăng nhập hết hạn sau 12 giờ, đăng xuất là mất hiệu lực ngay.
- Giao diện chỉ chạy HTTPS và che secret khi hiển thị.
- Ghi lại đăng nhập và thay đổi cấu hình, kèm tên người dùng và IP.

**Giới hạn:** secret của các đích (S3, Splunk, Elasticsearch, HTTP) cũng nằm ở dạng đọc được trong `shared-config/vector.yaml`, vì Vector cần đọc trực tiếp. Ai có quyền root hoặc quyền dùng Docker trên máy chủ đều đọc được file này.

## Kiểm soát thư viện và bản vá

**Thư viện và image**

- Mỗi thư viện Python được ghim đúng một phiên bản, kèm hash trong `requirements.txt`. File tải về sai hash thì build dừng.
- Image Docker và GitHub Actions không dùng nhãn `latest`: image ghim theo số phiên bản, Trivy, Nuclei và Actions ghim theo digest hoặc commit hash.
- Alpine.js, CSS và font nằm sẵn trong repo, trình duyệt không tải gì từ CDN. Phiên bản ghi ở [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Mỗi lần push, GitHub Actions chạy unit test và dùng gitleaks tìm secret bị lộ.

**Khi chạy `sudo ./security_patch.sh --patch`**

1. Tải Trivy, Nuclei và dữ liệu CVE mới, rồi quét app đang chạy. Công cụ do script tải về được xoá khi chạy xong.
2. Chọn bản vá Python 3.14 và thư viện mới trong cùng nhánh phiên bản. Thư viện phát hành chưa đủ 7 ngày thì chưa dùng, trừ khi nó vá CVE mức HIGH hoặc CRITICAL.
3. Build image mới, cập nhật các gói Debian, rồi chạy unit test. App cũ vẫn chạy trong lúc này.
4. Thay app và theo dõi 2 phút. App mới lỗi thì script tự khôi phục image trước đó.
5. Quét lại và ghi báo cáo vào `security-reports/`: `summary.md` so sánh trước và sau, `sbom.cdx.json` liệt kê mọi thành phần.

Dùng `--scan` để chỉ quét. Script không vá Vector và docker-proxy, hai image này được cập nhật theo bản phát hành mới của app.

**Các bản đã phát hành**

| Phiên bản | Ngày | Thành phần | Bản vá |
|---|---|---|---|
| 0.8.2 | 2026-12-28 | Vector 0.64.0, Python 3.14.11, Debian 13 | Cập nhật mọi gói Debian trong image của app lúc build, gỡ `pip` khỏi image chạy |

Kết quả quét bản 0.8.2 bằng Trivy 0.77.0 ngày 2026-12-28, không có mục CRITICAL nào:

| Image | HIGH | MEDIUM | LOW | Chưa xếp mức | Đã có bản vá |
|---|---|---|---|---|---|
| App | 53 | 83 | 68 | 29 | 0 |
| Vector | 59 | 97 | 83 | 29 | 21, đều là gói Debian |
| docker-proxy (tuỳ chọn) | 10 | 2 | 0 | 0 | 12, đều ở thư viện chuẩn của Go |

Một CVE được đếm lại ở mỗi gói bị ảnh hưởng. Thư viện Python của app không có CVE nào được ghi nhận. Với image Vector, Trivy chỉ đọc được gói Debian, không đọc được thư viện bên trong Vector.

Trang **Nhật ký** cho biết phiên bản đang chạy. Mỗi bản phát hành sau sẽ thêm một dòng vào bảng trên.
