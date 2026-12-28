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
