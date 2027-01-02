# Sophos Log Collector

Thu thập log từ Sophos Firewall và Sophos Central, lưu trên máy chủ Linux của bạn, lưu dài hạn trên Amazon S3 và chuyển tiếp tới Splunk, Elasticsearch, Syslog hoặc HTTP. Cấu hình và theo dõi trên một giao diện web.

> Dự án độc lập, **không phải sản phẩm chính thức của Sophos**, không liên kết với Sophos và không được Sophos bảo trợ. "Sophos" là nhãn hiệu của chủ sở hữu tương ứng.

![Dashboard: nguồn log bên trái, Vector ở giữa, các đích bên phải](docs/images/dashboard.webp)

*Dashboard, dữ liệu mẫu.*

- Nhận log Firewall qua Syslog UDP, TCP hoặc TLS. Chỉ nhận từ thiết bị bạn cho phép.
- Lấy Event, Alert, Detection, Audit và Case từ Sophos Central, một hoặc nhiều tenant.
- Mỗi đích có hàng chờ riêng trên đĩa. S3 thiếu log thì đẩy bù được từ bản lưu trên máy chủ.
- Cảnh báo qua webhook, báo cáo ngày, tuần, tháng, và phân quyền Admin, Viewer.

Đang cân nhắc triển khai? Xem [Proposal](docs/proposal.md).

## Cách hoạt động

![Log từ Sophos Firewall và Sophos Central đi qua Vector tới Amazon S3, đĩa của máy chủ và các đích phụ. web-collector là giao diện web, lấy log Central và điều khiển Vector](docs/flow.svg)

Vector nhận và gửi log. `web-collector` là giao diện web, lấy log Sophos Central và cấu hình Vector. Giao diện dừng thì Vector vẫn nhận log Firewall.

## Giao diện

| Duyệt Firewall mới | Xem log trực tiếp |
|---|---|
| ![Thông tin và mẫu log của một Firewall đang chờ cho phép](docs/images/firewall-pending.webp) | ![Log thô và kết quả parse của cùng một dòng](docs/images/live-log.webp) |
| **Báo cáo ngày, tuần, tháng** | **Cảnh báo qua webhook** |
| ![Báo cáo ngày: kết luận, số log theo từng nguồn và Local Storage](docs/images/report.webp) | ![Trang cấu hình webhook sau khi gửi thử thành công](docs/images/webhook.webp) |

*Mọi hình đều dùng dữ liệu mẫu.*

## Yêu cầu

- Linux, ít nhất 4 GB RAM, có Docker Engine và Compose từ 2.24.4. Docker chạy bằng root (kiểu cài mặc định), không dùng rootless.
- Ít nhất 15 GB trống cho hàng chờ ở phân vùng chứa `/var/lib/docker`, và một ổ hoặc phân vùng riêng cho log (`/srv/sophos-logs`).
- Cổng 443, 514 và 6514 còn trống. Chỉ mở 443 cho mạng nội bộ hoặc VPN, 514 và 6514 cho IP của các Firewall.
- Một tên DNS trỏ tới máy chủ.

## Cài đặt

```bash
git clone https://github.com/499K/log-collector-for-sophos.git
cd log-collector-for-sophos
sudo ./setup.sh
docker compose up -d --build
```

`setup.sh` hỏi tên DNS của máy chủ, hệ điều hành trong container, và có theo dõi container hay không.

**Hệ điều hành trong container:** mặc định là Alpine. Muốn dùng Debian thì nhập `debian` khi `setup.sh` hỏi. Red Hat UBI 9 là lựa chọn on-demand: chưa có trong repo, chỉ làm khi có yêu cầu.

## Bắt đầu sử dụng

1. Xem `ADMIN_TOKEN` trên máy chủ:
   ```bash
   sudo grep '^ADMIN_TOKEN=' .env
   ```
2. Mở `https://<tên DNS của máy chủ>`. Trình duyệt cảnh báo certificate ở lần đầu, vì certificate do CA riêng của máy chủ ký.
3. Tạo Admin đầu tiên: tự đặt tên đăng nhập, mật khẩu ít nhất 10 ký tự, và nhập `ADMIN_TOKEN`.
4. Bật **Local Storage** trước. Log đến khi chưa có đích lưu trữ sẽ không được lưu.
5. Thêm Firewall hoặc Sophos Central bằng **Thêm nguồn**, rồi thiết lập **Amazon S3** nếu cần.

Các bước chi tiết có hình nằm trong [Hướng dẫn sử dụng](docs/user-guide.md).

## Vận hành

**Backup:** mở **Cài đặt**, **Backup và Restore**, đặt mật khẩu cho file, rồi bấm **Tải backup**. Chuyển sang máy khác thì dùng **Restore** với file này.

**Nâng cấp:** tải backup trước, rồi chạy trong thư mục cài đặt:

```bash
git pull
sudo ./setup.sh
docker compose up -d --build
```

Từ bản 0.8.3, container mặc định dùng Alpine. Nâng cấp từ bản 0.8.2 thì chuyển từ Debian sang Alpine, dữ liệu và cấu hình giữ nguyên. Muốn ở lại Debian thì nhập `debian` khi `setup.sh` hỏi.

**Vá bảo mật:** `sudo ./security_patch.sh`

**Kiểm tra khi có lỗi:** `sudo ./diagnose.sh`

Đừng dùng `docker compose down -v`, vì lệnh đó xoá hàng chờ còn log chưa gửi.

### Đổi certificate

Thay `server.crt`, `server.key` và `ca.crt` trong `tls/server/`, rồi chạy `sudo ./setup.sh` và `docker compose restart`. Cách cấp lại certificate từ CA có sẵn nằm trong [Hướng dẫn sử dụng](docs/user-guide.md#đổi-certificate).

### Khoá mã hoá

Secret trong `app-data/state.json` được mã hoá và chỉ mở được trên máy chủ này. App báo lỗi file khoá thì chạy các lệnh sau, tạo Admin tạm, rồi Restore ngay từ file backup:

```bash
docker compose stop web-collector
sudo mv app-data "app-data.$(date +%F)" && sudo ./setup.sh
docker compose up -d web-collector
```

## Tài liệu

- [Hướng dẫn sử dụng](docs/user-guide.md): cài đặt, cấu hình, vận hành và xử lý sự cố
- [Chuẩn bị Amazon S3](docs/aws-s3.md): tạo bucket, cấp quyền, đổi key
- [Proposal](docs/proposal.md): nhu cầu, giải pháp, tính năng và các bước triển khai

Tìm thấy lỗ hổng bảo mật thì báo riêng theo [SECURITY.md](SECURITY.md), đừng mở issue công khai.

## License

[Apache License 2.0](LICENSE). Thành phần của bên thứ ba giữ license riêng, xem [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
