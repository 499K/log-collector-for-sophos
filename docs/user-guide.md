# Hướng dẫn triển khai và sử dụng

Dành cho người cài đặt và vận hành Sophos Log Collector 0.8.x. Đi theo thứ tự các phần A, B, C để có một hệ thống nhận và lưu log. Phần D và E dùng để tra cứu khi vận hành.

Tên, IP, tài khoản và số log trong hình là dữ liệu mẫu, hãy thay bằng giá trị của bạn.

## Mục lục

- [Phần A. Trước khi cài](#phần-a-trước-khi-cài)
  - [Hệ thống làm gì](#hệ-thống-làm-gì)
  - [Danh sách cần chuẩn bị](#danh-sách-cần-chuẩn-bị)
  - [Cổng và kết nối](#cổng-và-kết-nối)
  - [Khi máy chủ là LXC container trên Proxmox](#khi-máy-chủ-là-lxc-container-trên-proxmox)
- [Phần B. Cài đặt](#phần-b-cài-đặt)
  - [Lấy mã nguồn](#lấy-mã-nguồn)
  - [Chọn thư mục log (tuỳ chọn)](#chọn-thư-mục-log-tuỳ-chọn)
  - [Chạy setup.sh](#chạy-setupsh)
  - [Khởi động](#khởi-động)
  - [Mở giao diện và certificate](#mở-giao-diện-và-certificate)
  - [Tạo Admin đầu tiên](#tạo-admin-đầu-tiên)
  - [Màn hình đầu tiên](#màn-hình-đầu-tiên)
- [Phần C. Cấu hình](#phần-c-cấu-hình)
  - [Bật Local Storage](#bật-local-storage)
  - [Thêm Sophos Firewall](#thêm-sophos-firewall)
  - [Firewall chờ cho phép](#firewall-chờ-cho-phép)
  - [Gửi log qua TLS](#gửi-log-qua-tls)
  - [Kết nối Sophos Central](#kết-nối-sophos-central)
  - [Lưu trên Amazon S3](#lưu-trên-amazon-s3)
  - [Thêm đích khác](#thêm-đích-khác)
  - [Nhận log từ](#nhận-log-từ)
  - [Kiểm tra log đã tới từng đích](#kiểm-tra-log-đã-tới-từng-đích)
- [Phần D. Sử dụng hằng ngày](#phần-d-sử-dụng-hằng-ngày)
  - [Dashboard](#dashboard)
  - [Log trực tiếp](#log-trực-tiếp)
  - [Báo cáo](#báo-cáo)
  - [Cảnh báo qua webhook](#cảnh-báo-qua-webhook)
  - [Nhật ký và chế độ DEBUG](#nhật-ký-và-chế-độ-debug)
  - [Quản lý user](#quản-lý-user)
  - [Đổi mật khẩu và quên mật khẩu](#đổi-mật-khẩu-và-quên-mật-khẩu)
- [Phần E. Vận hành và xử lý sự cố](#phần-e-vận-hành-và-xử-lý-sự-cố)
  - [Tra cứu log trên máy chủ](#tra-cứu-log-trên-máy-chủ)
  - [Backup và Restore](#backup-và-restore)
  - [Đẩy bù lên S3](#đẩy-bù-lên-s3)
  - [Vá bảo mật](#vá-bảo-mật)
  - [Cập nhật ứng dụng](#cập-nhật-ứng-dụng)
  - [Đổi certificate](#đổi-certificate)
  - [Đặt sau reverse proxy](#đặt-sau-reverse-proxy)
  - [Xử lý sự cố](#xử-lý-sự-cố)
  - [diagnose.sh](#diagnosesh)
- [Phụ lục](#phụ-lục)
  - [Cổng](#cổng)
  - [File và thư mục](#file-và-thư-mục)
  - [Biến trong .env](#biến-trong-env)
  - [Lệnh thường dùng](#lệnh-thường-dùng)
  - [Phần chưa được thử](#phần-chưa-được-thử)

## Phần A. Trước khi cài

### Hệ thống làm gì

Sophos Log Collector chạy trên một máy chủ Linux và gồm các container sau:

| Container | Việc |
|---|---|
| `vector` | Nhận syslog từ Firewall, phân tích, giữ hàng chờ (buffer) và gửi log tới các đích |
| `web-collector` | Giao diện web, kéo log từ Sophos Central, sinh cấu hình cho Vector, gửi cảnh báo, xoá log quá hạn |
| `docker-proxy` | Tuỳ chọn. Cho giao diện đọc trạng thái và log của ba container này |

![Sơ đồ: log từ Sophos Firewall và Sophos Central đi qua Vector tới đĩa của máy chủ, Amazon S3 và các đích khác](flow.svg)

Vector chạy độc lập với giao diện. Khi `web-collector` dừng, Vector vẫn nhận và gửi log Firewall, chỉ có việc kéo log Sophos Central là tạm ngừng.

### Danh sách cần chuẩn bị

- Máy chủ Linux có Docker Engine và Compose v2, bản Compose từ 2.24.4. Ít nhất 4 GB RAM.
- Docker được cài và chạy bằng root, là kiểu cài mặc định. Không dùng Docker rootless, vì kiểu này mặc định không mở được cổng 443, 514 và không giữ IP nguồn mà ứng dụng cần để nhận ra Firewall.
- Quyền `sudo` trên máy chủ, và các lệnh `git`, `openssl`. Nên cài thêm `jq` để tra cứu log.
- Một tên DNS trỏ tới máy chủ, ví dụ `collector.example.com`.
- Ít nhất 15 GB trống ở phân vùng chứa `/var/lib/docker`, dùng cho buffer.
- Một ổ hoặc phân vùng riêng cho thư mục log, mặc định là `/srv/sophos-logs`.
- IP và Device ID của từng Firewall. Chưa biết Device ID cũng được, ứng dụng đọc được từ log.
- Client ID và Client Secret của Sophos Central, nếu lấy log từ Central.
- Bucket S3 và key, nếu lưu dài hạn trên S3. Phần C có hướng dẫn tạo.

Kiểm tra Docker:

```bash
docker version --format '{{.Server.Version}}'
docker compose version
```

#### Tính dung lượng đĩa cho log

Lấy số GB log thô mỗi ngày × số ngày lưu ÷ tỷ lệ nén × 1,3. Ví dụ 20 GB mỗi ngày, lưu 30 ngày, nén 6 lần thì cần khoảng 130 GB. Tỷ lệ nén là giả định. Sau một đến hai ngày chạy thật, mở **Local Storage** để xem số đo và tính lại.

### Cổng và kết nối

**Cổng nhận vào**

| Cổng | Dùng cho | Chỉ nên cho phép từ |
|---|---|---|
| 443 TCP | Giao diện web | Mạng nội bộ hoặc VPN |
| 514 UDP và TCP | Syslog không mã hoá | IP của các Firewall |
| 6514 TCP | Syslog TLS | IP của các Firewall |

> [!WARNING]
> Docker tự mở cổng trong iptables, nên quy tắc của `ufw` không chặn được các cổng này. Hãy chặn ở firewall mạng hoặc trong chain `DOCKER-USER`.

**Kết nối ra ngoài, đều là HTTPS cổng 443**

| Địa chỉ | Cần cho |
|---|---|
| `id.sophos.com`, `api.central.sophos.com`, `api-*.central.sophos.com` | Sophos Central |
| `api.taegis.sophos.com` | Detection và Case |
| `s3.<region>.amazonaws.com`, `<bucket>.s3.<region>.amazonaws.com` | Amazon S3 |
| Docker Hub, PyPI, kho gói Alpine hoặc Debian | Lúc cài đặt, cập nhật và vá bảo mật |
| GitHub và máy chủ dữ liệu của Trivy | `security_patch.sh` |

Kiểm tra cổng còn trống trước khi cài:

```bash
sudo ss -lntup | grep -E ':(443|514|6514)\b'
```

Không có dòng nào là còn trống. Cổng 514 bị chiếm thường là do `rsyslog`.

### Khi máy chủ là LXC container trên Proxmox

Bỏ qua mục này nếu bạn dùng máy vật lý hoặc máy ảo.

LXC container dùng chung kernel với máy Proxmox, nên không tự nâng được bộ đệm nhận UDP. Với mức mặc định khoảng 208 KB, log UDP gửi dồn dập có thể bị mất. Hãy nâng mức này trên **máy Proxmox**, không phải trong container. Các bước dưới đây chưa được chạy thử trên Proxmox thật.

1. Xem mức hiện tại và ghi lại. Nếu đã từ 4194304 trở lên thì bỏ qua bước 2.

```bash
sysctl -n net.core.rmem_max
```

2. Chạy bằng root trên máy Proxmox:

```bash
echo 'net.core.rmem_max = 4194304' > /etc/sysctl.d/90-sophos-log-collector.conf
sysctl -p /etc/sysctl.d/90-sophos-log-collector.conf
```

3. Đọc lại bằng lệnh ở bước 1, trên máy Proxmox và trong container. Cả hai phải từ 4194304 trở lên. Phải đọc lại vì `sysctl` có thể không báo lỗi dù kernel từ chối.

4. Nếu collector đã chạy từ trước, khởi động lại Vector trong thư mục cài đặt `log-collector-for-sophos`. Log UDP gửi tới trong lúc này bị mất.

```bash
docker compose restart vector
```

Khi cài trong LXC, `setup.sh` tự thêm `docker-compose.lxc.yml` để CPU và RAM trên giao diện là của container này. Khi đó `web-collector` thấy được danh sách tiến trình của máy chủ. Không muốn vậy thì sửa thành `COMPOSE_FILE=docker-compose.yml` trong `.env` rồi chạy `docker compose up -d`.

## Phần B. Cài đặt

### Lấy mã nguồn

```bash
git clone https://github.com/499K/log-collector-for-sophos.git
cd log-collector-for-sophos
grep '^VERSION' python-app/logs.py
```

Dòng cuối in ra phiên bản đang cài, dạng `VERSION = "0.8.x"`, trong đó `x` là số bản sửa lỗi.

Thư mục `log-collector-for-sophos` vừa tạo là **thư mục cài đặt**. Các lệnh `docker compose` và các script `.sh` trong tài liệu này đều chạy tại đây.

> [!NOTE]
> Giữ nguyên tên thư mục cài đặt sau khi cài. Docker Compose lấy tên thư mục làm tên project, nên đổi tên sẽ tạo ra bộ container và buffer mới.

### Chọn thư mục log (tuỳ chọn)

Mặc định log nằm ở `/srv/sophos-logs`. Muốn đổi thì tạo `.env` **trước** khi chạy `setup.sh`:

```bash
install -m 600 .env.example .env
sed -i "s|^ADMIN_TOKEN=.*|ADMIN_TOKEN=$(openssl rand -hex 32)|; s|^SESSION_SECRET=.*|SESSION_SECRET=$(openssl rand -hex 32)|" .env
sed -i 's|^LOCAL_LOG_DIR=.*|LOCAL_LOG_DIR=/data/sophos-logs|' .env
```

Thay `/data/sophos-logs` bằng đường dẫn tuyệt đối của bạn. `setup.sh` đổi chủ sở hữu của thư mục này, nên hãy dùng một thư mục dành riêng cho log.

### Chạy setup.sh

```bash
sudo ./setup.sh
```

Script hỏi ba câu:

1. **Tên DNS của máy chủ này.** Tên này nằm trong certificate. Nhập tên mà trình duyệt và Firewall dùng để gọi tới, ví dụ `collector.example.com`.
2. **Hệ điều hành trong container.** Nhấn Enter để dùng Alpine, hoặc nhập `debian`. Alpine nhẹ và ít gói hơn. Tính năng của hai bản giống nhau, và đổi lại được sau.
3. **Theo dõi container và xem nhật ký trên UI?** Chọn `y` nếu muốn xem trạng thái container và trang Nhật ký trên giao diện. Khi đó có thêm container `docker-proxy` được đọc Docker socket. Bỏ qua thì vẫn bật được sau.

Ví dụ kết quả, đã bỏ các dòng tiến trình của openssl:

```text
Tên DNS của máy chủ này [collector.example.com]: collector.example.com
Hệ điều hành trong container, alpine hoặc debian [alpine]: 
Theo dõi container và xem nhật ký trên UI? Cần thêm một container được đọc Docker socket [y/N]: y
Certificate request self-signature ok
subject=CN = collector.example.com
CẢNH BÁO: /srv/sophos-logs nằm chung phân vùng với /. Nên dùng ổ hoặc phân vùng riêng.

Xong. Bước tiếp theo:
  docker compose up -d --build
  Mở https://collector.example.com rồi tạo tài khoản Admin bằng ADMIN_TOKEN trong file .env.
  Trình duyệt sẽ cảnh báo certificate, vì CA này chỉ do máy chủ tự tạo.
```

Script chuẩn bị các phần sau, và chạy lại không ghi đè những gì đã có:

- File `.env` với `ADMIN_TOKEN` và `SESSION_SECRET` ngẫu nhiên.
- Một CA riêng hạn 10 năm và một certificate cho máy chủ hạn 820 ngày, trong `tls/`.
- Thư mục log, `app-data`, `shared-config` với đúng quyền.
- Bộ đệm UDP `net.core.rmem_max` của máy chủ lên 4 MB.

Nếu script in ra dòng **CẢNH BÁO**, hãy đọc và xử lý trước khi chạy tiếp.

### Khởi động

```bash
docker compose up -d --build
docker compose ps
```

Lần đầu mất vài phút để tải và build. `web-collector` chuyển sang `healthy` sau khoảng 30 giây.

Ví dụ kết quả, rút gọn còn tên và trạng thái:

```text
NAME                                       STATUS
log-collector-for-sophos-docker-proxy-1    Up 2 minutes
log-collector-for-sophos-vector-1          Up 2 minutes
log-collector-for-sophos-web-collector-1   Up 2 minutes (healthy)
```

### Mở giao diện và certificate

Mở `https://collector.example.com`. Trình duyệt cảnh báo ở lần đầu, vì certificate do CA riêng của máy chủ này ký. Có hai cách để hết cảnh báo:

- Cài `tls/server/ca.crt` vào máy của bạn như một CA tin cậy.
- Dùng certificate của công ty. Xem [Đổi certificate](#đổi-certificate).

Không cài `tls/ca.key` và không chép file này ra ngoài. Đó là khoá của CA.

### Tạo Admin đầu tiên

Lấy `ADMIN_TOKEN` trên máy chủ:

```bash
sudo grep '^ADMIN_TOKEN=' .env
```

Trên giao diện, nhập tên đăng nhập, mật khẩu ít nhất 10 ký tự và `ADMIN_TOKEN`, rồi bấm **Lưu và đăng nhập**. Tên đăng nhập dùng chữ thường, số và các dấu chấm, gạch dưới, gạch ngang.

<img src="images/first-admin.webp" alt="Màn hình khi chưa có tài khoản nào." width="600">

*Màn hình khi chưa có tài khoản nào.*

`ADMIN_TOKEN` cho phép tạo hoặc cứu tài khoản Admin bất cứ lúc nào. Hãy giữ kín như mật khẩu root.

### Màn hình đầu tiên

Sau khi đăng nhập, **Dashboard** báo chưa có đích lưu trữ. Hãy bật Local Storage trước khi thêm nguồn, vì log nhận được khi chưa có đích sẽ không được lưu.

<img src="images/dashboard-empty.webp" alt="Dashboard khi vừa cài xong. Chưa có nguồn, hai đích đang tắt.">

*Dashboard khi vừa cài xong. Chưa có nguồn, hai đích đang tắt.*

## Phần C. Cấu hình

### Bật Local Storage

Gạt công tắc cạnh **Local Storage** trên sơ đồ là bật với mức mặc định. Muốn chỉnh, bấm vào tên **Local Storage**.

<img src="images/local-form.webp" alt="Bảng Local Storage." width="600">

*Bảng Local Storage.*

| Ô | Ý nghĩa | Mặc định |
|---|---|---|
| **Số ngày lưu** | File cũ hơn bị xoá. Nhận từ 1 đến 365 | 14 |
| **Cảnh báo khi đĩa dùng (%)** | Hiện cảnh báo vàng | 80 |
| **Xoá khẩn cấp từ (%)** | Xoá file cũ nhất cho tới khi đĩa xuống dưới mức này, trừ file của ngày hôm nay (UTC) | 90 |
| **Log Firewall**, **Log Central** | Loại log được lưu trên máy chủ | Cả hai |
| **Ghi manifest SHA-256** | Ghi mã băm của từng file, dùng khi cần chứng minh file không bị sửa | Tắt |
| **Giờ dọn (UTC)** | Giờ chạy việc xoá file quá hạn. 1 giờ UTC là 8 giờ sáng ở Việt Nam | 1 |

Bấm **Lưu**. Bấm **Test ghi đĩa** để kiểm tra ứng dụng ghi được vào thư mục log.

Phần **Theo từng nguồn** trong cùng bảng cho đặt số ngày riêng, ví dụ giữ log Audit 90 ngày. Sửa xong phải bấm **Lưu** ở phía trên. Giảm số ngày lưu sẽ xoá file cũ hơn ở lần dọn kế tiếp, nên ứng dụng hỏi lại trước.

### Thêm Sophos Firewall

> [!NOTE]
> Khai báo Firewall trên giao diện **trước**, rồi mới bật syslog trên Firewall. Log của thiết bị chưa được phép bị chặn và không lưu lại.

1. Trên Dashboard, bấm **Thêm nguồn**, chọn **Sophos Firewall**.
2. Điền các ô, rồi bấm **Lưu**.

<img src="images/fw-add.webp" alt="Khai báo một Firewall." width="600">

*Khai báo một Firewall.*

| Ô | Cách điền |
|---|---|
| **Tên** | Chữ thường, số và dấu gạch ngang, ví dụ `fw-ha-noi`. Tên này là tên thư mục log và không đổi được sau khi lưu |
| **Tên hiển thị (tuỳ chọn)** | Tên dễ đọc trên sơ đồ, đổi được |
| **IP** | Địa chỉ mà collector nhìn thấy khi log gửi tới. Nếu có NAT ở giữa thì là IP sau NAT. Nhiều IP thì cách nhau bằng dấu phẩy |
| **Device ID** | Giá trị `device_id` trong log. Cụm HA thì nhập cả hai máy, cách nhau bằng dấu phẩy. Để trống thì mọi thiết bị gửi từ IP trên đều được nhận |
| **Nhận cả log không có Device ID từ IP trên** | Chỉ bật khi thiết bị gửi log không có trường này |
| **Báo khi không có log trong** | Số phút im lặng thì cảnh báo, mặc định 15. Đặt 0 để tắt |

#### Cấu hình trên Firewall

Tên menu khác nhau theo phiên bản SFOS, nên phần này chỉ nêu các giá trị cần đặt. Thực hiện trong phần cấu hình syslog server của Firewall:

1. Thêm một syslog server mới, địa chỉ là tên DNS hoặc IP của máy chủ collector.
2. Chọn port 514 với UDP. Nếu dùng TLS thì theo mục [Gửi log qua TLS](#gửi-log-qua-tls).
3. Chọn định dạng log là Device standard format.
4. Bật gửi các nhóm log cần lưu tới syslog server vừa tạo: Firewall, IPS, Web Filter, ATP, VPN, Authentication, System. Để log của một rule được ghi, rule đó cũng phải bật ghi log.

Sau khi lưu trên Firewall, mở lại Firewall đó trên sơ đồ của collector. Số log phải tăng sau vài giây. Xem nội dung bằng [Log trực tiếp](#log-trực-tiếp).

### Firewall chờ cho phép

Khi một thiết bị chưa khai báo gửi log tới, log bị chặn. Sơ đồ hiện điểm **Firewall chờ cho phép** và Dashboard có cảnh báo.

<img src="images/dashboard-pending.webp" alt="Cảnh báo và điểm Firewall chờ cho phép trên Dashboard.">

*Cảnh báo và điểm "Firewall chờ cho phép" trên Dashboard.*

Bấm vào để xem IP, tên, Device ID và vài mẫu log, rồi chọn:

<img src="images/firewall-pending.webp" alt="Bảng quyết định cho một thiết bị lạ." width="600">

*Bảng quyết định cho một thiết bị lạ.*

| Lựa chọn | Dùng khi |
|---|---|
| **Cho phép** | Đây là Firewall mới. Nhập tên rồi bấm nút |
| **Gộp** | Thiết bị thuộc một Firewall đã khai báo, ví dụ máy còn lại của cụm HA, hoặc máy vừa thay |
| **Từ chối** | Không phải thiết bị của bạn. Log tiếp tục bị chặn và không hỏi lại |
| **Đổi sang IP mới**, **Nhận cả hai IP** | Hiện thay cho hai nút đầu khi Device ID đã biết nhưng gửi từ IP khác |

Hãy kiểm tra IP và Device ID với người quản lý Firewall trước khi cho phép, vì tên thiết bị trong log có thể giả mạo. Thiết bị đã từ chối nằm ở danh sách **Đã từ chối**, bấm **Hỏi lại** để xét lại.

### Gửi log qua TLS

TLS mã hoá log trên đường truyền và tránh mất log khi gửi dồn dập như UDP. Secure log transmission từ Firewall thật chưa được thử với collector, nên hãy làm theo đúng thứ tự dưới đây để không mất log.

1. Trong bảng của Firewall, mở mục **Gửi log qua TLS, cổng 6514** và tải **CA của collector**.

<img src="images/fw-tls.webp" alt="Mục TLS của một Firewall." width="600">

*Mục TLS của một Firewall.*

2. Trên Firewall, import CA này. Sau đó sửa syslog server: địa chỉ là **tên DNS** của collector đúng như trong certificate, port 6514, và bật Secure log transmission.

3. Chờ tới khi log mới xuất hiện ở **Log trực tiếp**, rồi mới bật **Chỉ nhận qua TLS, bỏ log của Firewall này gửi tới cổng 514** và bấm **Lưu**.

4. Tuỳ chọn, để collector kiểm tra certificate của Firewall: dán CA đã ký certificate của Firewall vào ô **CA đã ký certificate của Firewall này (PEM)** cho **mọi** Firewall dùng cổng 6514. Sau đó mở **Cổng nhận log, dùng chung cho mọi Firewall** và bật **Cổng 6514 chỉ nhận thiết bị có certificate do CA đã khai báo ký**.

<img src="images/fw-ports.webp" alt="Phần cài đặt dùng chung cho mọi Firewall." width="600">

*Phần cài đặt dùng chung cho mọi Firewall.*

IP nguồn của UDP và Device ID đều có thể giả mạo. Phải bật cả bước 3 và bước 4 mới chống được người cố ý gửi log giả.

Ô **Giữ log gốc bên cạnh bản đã parse** trong cùng phần này đang bật theo mặc định. Hãy giữ nguyên, vì log gốc cần khi phải đối chiếu.

### Kết nối Sophos Central

#### Tạo credential

Trong Sophos Central, vào *Global Settings*, *API Credentials Management*, *Add Credential*. Chọn role dành cho SIEM, chỉ có quyền đọc. Chỉ dùng credential cấp tenant, không dùng cấp Partner hoặc Organization. Lưu lại Client ID và Client Secret.

#### Thêm nguồn

1. Trên Dashboard, bấm **Thêm nguồn**, chọn **Sophos Central**.
2. Nhập **Tên**, **Client ID** và **Client Secret**.
3. Chọn loại log cần lấy. Bấm dấu **?** cạnh tên để xem loại đó là gì.
4. Bấm **Test Sophos API**. Kết nối được thì hiện tenant và data region.
5. Bấm **Lưu**.

<img src="images/central-add.webp" alt="Thêm nguồn Sophos Central, sau khi bấm Test Sophos API." width="600">

*Thêm nguồn Sophos Central, sau khi bấm "Test Sophos API".*

| Loại | Nội dung | Cần gì |
|---|---|---|
| **Event** | Hoạt động hằng ngày của máy và user | Credential cấp tenant. API chỉ giữ 24 giờ |
| **Alert** | Việc cần người xử lý | Credential cấp tenant. API chỉ giữ 24 giờ |
| **Detection** | Hành vi đáng ngờ, có điểm mức độ | License XDR hoặc MDR |
| **Audit** | Ai đã làm gì trong Sophos Central. Có email và IP của admin | Credential có quyền đọc loại này |
| **Case** | Vụ việc điều tra. Mỗi lần thay đổi là một dòng mới, dòng có `updatedAt` mới nhất là hiện trạng | License XDR hoặc MDR |

Loại nào bị từ chối thì giao diện nêu tên loại đó, các loại khác vẫn chạy. Lần đầu, ứng dụng lấy log của 12 giờ gần nhất, riêng Case là 30 ngày. Sau đó cứ 60 giây lấy một lần.

<img src="images/central-panel.webp" alt="Nguồn Central đang chạy, có số log của lần lấy gần nhất." width="600">

*Nguồn Central đang chạy, có số log của lần lấy gần nhất.*

- **Force Sync** lấy log ngay, không chờ chu kỳ kế tiếp.
- **Mức Detection thấp nhất** bỏ các Detection dưới mức đã chọn. Để **Lấy tất cả** nếu cần điều tra sau này.
- Mục **Nâng cao** có chu kỳ lấy log và nút **Lấy lại log cũ**. Chỉ dùng nút này khi vị trí đang đọc bị hỏng, vì log có thể bị trùng.
- Nhiều tenant thì thêm mỗi tenant một nguồn.

### Lưu trên Amazon S3

Các lệnh `aws` dưới đây chạy bằng tài khoản quản trị AWS của bạn, trên máy của bạn hoặc CloudShell. Thay `example-sophos-logs`, `ap-southeast-1` và `prod` bằng tên bucket, region và prefix của bạn.

#### Bước 1. Tạo bucket

```bash
aws s3api create-bucket --bucket example-sophos-logs --region ap-southeast-1 \
  --create-bucket-configuration LocationConstraint=ap-southeast-1
```

Với region `us-east-1`, bỏ dòng `--create-bucket-configuration`. Giữ bật cả bốn mục của Block Public Access. Nên dành riêng bucket này cho log.

#### Bước 2. Cấp quyền ghi

Collector chỉ cần quyền `s3:PutObject`. Lưu nội dung sau thành `collector-write.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::example-sophos-logs/prod/*"
    }
  ]
}
```

Hai lỗi hay gặp là thiếu `/*` ở cuối, và prefix trong policy khác với prefix nhập trên giao diện. Không dùng prefix thì `Resource` là `arn:aws:s3:::example-sophos-logs/*`.

Trong các lệnh dưới đây, `sophos-log-collector` là tên user hoặc role trên AWS, không phải thư mục trên máy chủ.

**Máy chủ ở ngoài AWS: dùng access key**

```bash
aws iam create-user --user-name sophos-log-collector
aws iam put-user-policy --user-name sophos-log-collector --policy-name s3-write --policy-document file://collector-write.json
aws iam create-access-key --user-name sophos-log-collector
```

Nhập key thẳng vào giao diện. Đừng gửi qua chat hay email.

**Máy chủ là EC2: nên dùng IAM role.** Cách này không phải lưu key. Phần này viết theo tài liệu AWS, chưa chạy thử với collector. Lưu nội dung sau thành `ec2-trust.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Principal": { "Service": "ec2.amazonaws.com" }, "Action": "sts:AssumeRole" }
  ]
}
```

```bash
aws iam create-role --role-name sophos-log-collector --assume-role-policy-document file://ec2-trust.json
aws iam put-role-policy --role-name sophos-log-collector --policy-name s3-write --policy-document file://collector-write.json
aws iam create-instance-profile --instance-profile-name sophos-log-collector
aws iam add-role-to-instance-profile --instance-profile-name sophos-log-collector --role-name sophos-log-collector
aws ec2 associate-iam-instance-profile --instance-id <instance-id> --iam-instance-profile Name=sophos-log-collector
aws ec2 modify-instance-metadata-options --instance-id <instance-id> --http-put-response-hop-limit 2 --http-endpoint enabled
```

Lệnh cuối cần thiết vì container đi qua thêm một hop mới tới được metadata của EC2. Mọi container trên máy này đều lấy được quyền của role, nên đừng gắn thêm quyền khác.

#### Bước 3. Nối vào collector

1. Trên sơ đồ, bấm **Amazon S3**.
2. Nhập **Bucket**, **Region** và **Prefix (tuỳ chọn)**.
3. Ở **Xác thực**, chọn **Access key** rồi nhập hai ô key, hoặc chọn **IAM role của máy chủ**.
4. Bấm **Lưu**. Ứng dụng ghi thử một file nhỏ vào bucket trước khi lưu.

<img src="images/s3-form.webp" alt="Form Amazon S3." width="600">

*Form Amazon S3.*

Nếu S3 từ chối, ứng dụng không lưu và hiện mã lỗi:

<img src="images/s3-denied.webp" alt="S3 trả 403 vì key thiếu quyền ghi vào prefix này." width="600">

*S3 trả 403 vì key thiếu quyền ghi vào prefix này.*

Nếu chỉ là chưa kết nối được, ứng dụng hỏi có muốn vẫn lưu không. Chỉ chọn lưu khi chắc chắn thông tin đúng. Khi S3 trả lỗi 403 hoặc 404, Vector bỏ log đó và không gửi lại.

Theo mặc định, S3 nhận log mỗi 15 phút, hoặc sớm hơn khi đủ lô 50 MB. File đầu tiên vì vậy xuất hiện chậm nhất khoảng 15 phút sau khi có log. Hai mức này chỉnh được trong **Nâng cao**.

#### Tự xoá log cũ trên S3

Ứng dụng chỉ xoá log trên máy chủ. Trên S3, hãy đặt lifecycle rule. Ví dụ này xoá log sau 365 ngày và **không khôi phục được**, nên hãy sửa số ngày theo quy định của bạn. Lưu thành `lifecycle.json`:

```json
{
  "Rules": [
    {
      "ID": "sophos-logs",
      "Status": "Enabled",
      "Filter": { "Prefix": "prod/" },
      "Expiration": { "Days": 365 },
      "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 7 }
    }
  ]
}
```

```bash
aws s3api get-bucket-lifecycle-configuration --bucket example-sophos-logs
aws s3api put-bucket-lifecycle-configuration --bucket example-sophos-logs --lifecycle-configuration file://lifecycle.json
```

Lệnh thứ hai thay toàn bộ rule đang có của bucket, nên hãy xem kết quả lệnh đầu trước. Mã hoá bằng KMS key riêng và cách đổi access key nằm trong [Chuẩn bị Amazon S3](aws-s3.md).

### Thêm đích khác

Bấm **Thêm đích** trên sơ đồ, chọn loại đích, rồi điền form. Mọi form đích có chung ba phần:

- **Công tắc** ở đầu form. Khi tắt, chỉ cần nhập **Tên** là lưu được. Sơ đồ ghi **Chưa cấu hình xong**, và Vector chưa gửi gì tới đó cho tới khi bạn điền đủ và bật lên.
- **Nhận log từ**, xem [bên dưới](#nhận-log-từ).
- **Nâng cao**, có dung lượng buffer và ô **Bỏ log Firewall gốc, chỉ gửi bản đã parse**. Form Syslog không có ô này.

Sau khi lưu, mở lại đích và bấm **Test bản đã lưu**. Nút này kiểm tra cấu hình đã lưu, không kiểm tra những gì bạn vừa sửa mà chưa lưu.

Các đích dưới đây mới được thử với máy chủ giả lập, chưa thử với Splunk, Elasticsearch và SIEM thật. Riêng Syslog qua UDP và TLS mới kiểm tra cấu hình.

#### Splunk

Trên Splunk, tạo một HTTP Event Collector token và cho phép token ghi vào index bạn chọn.

<img src="images/splunk-form.webp" alt="Form Splunk HEC." width="600">

*Form Splunk HEC.*

**Endpoint** chỉ gồm địa chỉ và cổng, ví dụ `https://splunk.example.com:8088`, không kèm đường dẫn `/services/collector`. Khi test, ứng dụng gửi một event có nội dung `sophos-log-collector connection test`.

#### Elasticsearch

<img src="images/elastic-form.webp" alt="Form Elasticsearch với API key." width="600">

*Form Elasticsearch với API key.*

**Endpoint** nhận nhiều địa chỉ, cách nhau bằng dấu phẩy. **Xác thực** có ba kiểu: Không, Basic, API key. **Index pattern** mặc định là `sophos-%Y.%m.%d`, mỗi ngày một index. Tài khoản cần quyền ghi và tạo index theo mẫu này. Nút test chỉ kiểm tra kết nối và xác thực, không kiểm tra quyền ghi.

#### Syslog

<img src="images/syslog-form.webp" alt="Form Syslog." width="600">

*Form Syslog.*

Log Firewall được gửi đi ở dạng gốc. Log Central không có dạng gốc nên được gửi dưới dạng JSON trên một dòng. **Dùng TLS** chỉ có khi **Giao thức** là TCP. Với UDP, nút test chỉ cho biết đã gửi, không biết bên kia có nhận hay không.

#### HTTP

<img src="images/http-form.webp" alt="Form HTTP với một header xác thực." width="600">

*Form HTTP với một header xác thực.*

Ứng dụng gửi các log dưới dạng NDJSON, mỗi dòng một JSON, nén gzip. Đặt token ở **Header**, không đặt trong URI. Máy nhận phải trả mã 2xx.

### Nhận log từ

Mỗi đích chọn được nguồn log cần nhận:

| Lựa chọn | Đích nhận |
|---|---|
| **Tất cả nguồn** | Mọi Firewall và Central, kể cả nguồn thêm sau này |
| **Chỉ Firewall** | Mọi Firewall, kể cả Firewall thêm sau này |
| **Chỉ Central** | Mọi nguồn Central, kể cả nguồn thêm sau này |
| **Tự chọn nguồn** | Chỉ các nguồn được đánh dấu. Nguồn thêm sau này không tự được chọn |

<img src="images/pick-custom.webp" alt="Tự chọn nguồn cho một đích chỉ nhận log của một Firewall." width="600">

*"Tự chọn nguồn" cho một đích chỉ nhận log của một Firewall.*

### Kiểm tra log đã tới từng đích

Trước hết xem trên Dashboard. Mỗi đích ghi số log đã gửi, và bảng của đích có mục **Theo từng nguồn**.

<img src="images/dest-sources.webp" alt="Mục Theo từng nguồn trong bảng của đích S3." width="600">

*Mục "Theo từng nguồn" trong bảng của đích S3.*

Sau đó kiểm tra ở chính nơi nhận:

**Trên máy chủ**

```bash
sudo ls -lh /srv/sophos-logs/firewall/fw-ha-noi/
```

**Trên S3**, bằng tài khoản có quyền đọc, không phải key của collector:

```bash
aws s3 ls --recursive s3://example-sophos-logs/prod/ | tail
```

Đường dẫn trên S3 có dạng sau, ngày và giờ theo UTC:

```
prod/firewall-logs/source=fw-ha-noi/year=2026/month=12/day=28/<timestamp>-<uuid>.json.gz
prod/central-logs/source=central-hq/type=central_event/year=2026/month=12/day=28/<timestamp>-<uuid>.json.gz
```

**Trên Splunk**, tìm trong index bạn đã chọn, ví dụ index `sophos`:

```
index=sophos sophos_source=firewall | head 10
```

**Trên Elasticsearch**

```bash
curl -s -H 'Authorization: ApiKey <API key>' 'https://elastic.example.com:9200/_cat/indices/sophos-*?v'
```

**Với Syslog và HTTP**, xem log nhận được ở máy nhận. Log thật có `log_type` của Firewall, khác với dòng test.

## Phần D. Sử dụng hằng ngày

### Dashboard

<img src="images/dashboard.webp" alt="Dashboard khi hệ thống chạy bình thường.">

*Dashboard khi hệ thống chạy bình thường.*

- Dây xanh là bình thường, vàng là đang gửi lỗi, đỏ là đã bỏ log, nét đứt là đang tắt. Trạng thái cũng được ghi bằng chữ dưới tên.
- Công tắc cạnh từng điểm để bật hoặc tắt. Khi tắt một Firewall, log của nó bị bỏ. Khi tắt một nguồn Central, collector ngừng kéo log.
- Cảnh báo nằm phía trên sơ đồ, bấm **Xem** để mở đúng điểm liên quan.
- Số log tính từ lần Vector khởi động gần nhất. Mỗi bảng có biểu đồ 24 giờ, 7 ngày và 30 ngày.

Menu nằm bên trái, trên điện thoại thì nằm dưới đáy màn hình. Đèn ở cuối menu, hoặc ở góc trên của điện thoại, cho biết hệ thống đang chạy tốt hay có bao nhiêu cảnh báo, bấm vào để về Dashboard.

Dải số liệu dưới sơ đồ cho biết tốc độ nhận log, số đích chạy tốt, chỗ trống trên đĩa, CPU và RAM. Bấm vào **Vector** hoặc **CPU máy chủ** để xem buffer của từng đích, CPU, RAM, trạng thái container và cấu hình đang dùng.

<img src="images/vector-panel.webp" alt="Bảng Vector." width="600">

*Bảng Vector.*

Cột **Bị bỏ** khác 0 nghĩa là có log không tới được đích đó. Cột **Buffer** là phần đang chờ gửi. Buffer tăng đều nghĩa là đích nhận chậm hoặc đang lỗi.

### Log trực tiếp

Dùng để trả lời câu hỏi "log của Firewall này có tới không và có đọc đúng không". Mở Firewall trên sơ đồ, ở phần **Log trực tiếp** bấm **Xem trong 5 phút**.

<img src="images/live-log.webp" alt="Log thô và kết quả parse của cùng một dòng." width="600">

*Log thô và kết quả parse của cùng một dòng.*

Giao diện hiện tối đa 5 dòng mỗi giây, tự tắt sau 5 phút và không lưu lại. Mỗi lúc chỉ xem được một Firewall. Chỉ Admin dùng được chức năng này.

### Báo cáo

Bấm **Báo cáo** trên menu, chọn **Ngày**, **Tuần** hoặc **Tháng**, và chuyển kỳ bằng hai mũi tên cạnh ngày.

<img src="images/report.webp" alt="Báo cáo ngày.">

*Báo cáo ngày.*

- Đọc khung kết luận ở đầu trang trước. Mục ghi "Cần xem" là việc phải xử lý.
- **Log bị bỏ ở các đích** cộng số của mọi đích, nên một log bị bỏ ở hai đích được tính hai lần. Log S3 đã đẩy bù đủ thì số không có màu đỏ và có chữ "đã đẩy bù" bên dưới.
- Biểu đồ cho biết số log mỗi giờ, hoặc mỗi ngày với báo cáo tuần và tháng. Chỉ vào một cột để xem số cụ thể.
- **Tải CSV** mở được bằng Excel.
- **In** mở hộp thoại in của trình duyệt. Chọn lưu thành PDF để có file PDF.
- Ngày được chia theo `REPORT_TIMEZONE` trong `.env`, mặc định là giờ Việt Nam. Tên file log thì theo UTC.
- Số liệu báo cáo giữ 400 ngày. Viewer xem được báo cáo, trừ phần **Thay đổi cấu hình**.

### Cảnh báo qua webhook

Bấm **Cài đặt** trên menu, chọn **Webhook**, nhập **URL**, thêm header xác thực nếu máy nhận cần, đánh dấu **Gửi cảnh báo**, bấm **Test webhook** rồi **Lưu**.

<img src="images/webhook.webp" alt="Trang Webhook, sau khi gửi thử thành công.">

*Trang Webhook, sau khi gửi thử thành công.*

Collector gửi HTTP POST với nội dung JSON:

```json
{
  "event": "firing",
  "level": "critical",
  "target": "firewall:fw-ha-noi",
  "text": "Firewall Chi nhánh Hà Nội im lặng: 16 phút chưa có log nào. ...",
  "at": "2026-12-28T03:20:00+00:00",
  "since": "2026-12-28T03:19:00+00:00",
  "host": "collector.example.com",
  "source": "sophos-log-collector"
}
```

| `event` | Ý nghĩa |
|---|---|
| `firing` | Cảnh báo đã kéo dài ít nhất 1 phút. Cảnh báo mức `critical` chưa hết được nhắc lại mỗi ngày |
| `resolved` | Cảnh báo đã hết |
| `heartbeat` | Collector còn chạy, gửi mỗi 5 phút nếu bật |
| `report` | Tóm tắt báo cáo, gửi lúc 08:00 sau khi kỳ kết thúc |
| `test` | Do bấm **Test webhook** |

> [!NOTE]
> Hãy bật **Gửi heartbeat mỗi 5 phút**, và đặt hệ thống nhận tự báo khi mất heartbeat. Nếu máy chủ collector dừng hẳn, nó không tự gửi cảnh báo được.

Microsoft Teams cần định dạng riêng nên không nhận trực tiếp JSON này.

### Nhật ký và chế độ DEBUG

Trang **Nhật ký** hiện log vận hành của ứng dụng, Vector và docker-proxy. Lọc theo container, mức độ, khoảng thời gian và nội dung, rồi bấm **Tải về** nếu cần gửi cho người hỗ trợ.

<img src="images/logs.webp" alt="Trang Nhật ký hệ thống.">

*Trang Nhật ký hệ thống.*

- Gạt công tắc **App ghi mức DEBUG trong 1 giờ** khi cần chi tiết hơn. Công tắc tự tắt sau 1 giờ.
- Muốn Vector ghi chi tiết hơn thì thêm `VECTOR_LOG=debug` vào `.env` và chạy `docker compose up -d`. Lệnh này tạo lại Vector, nên log UDP tới trong lúc đó bị mất. Xong việc thì xoá dòng đó và chạy lại lệnh.
- Log của container mất khi container được tạo lại, ví dụ lúc cập nhật. Cần giữ thì tải về trước.

#### Bật hoặc tắt theo dõi container

Nếu trang báo **Chưa bật theo dõi container**, sửa trong `.env` thành `COMPOSE_PROFILES=containers`, rồi chạy:

```bash
sudo ./setup.sh
docker compose up -d
```

Để tắt, sửa trong `.env` thành `COMPOSE_PROFILES=` (để trống sau dấu bằng), rồi chạy hai lệnh sau. Vector không khởi động lại.

```bash
docker compose up -d
docker compose --profile containers rm -sf docker-proxy
```

### Quản lý user

Chỉ Admin thấy mục **Cài đặt**. Mở **Cài đặt**, **Quản lý user**, bấm **Thêm user**, nhập tên, mật khẩu và chọn quyền.

<img src="images/users.webp" alt="Trang Quản lý user, đang thêm một Viewer.">

*Trang Quản lý user, đang thêm một Viewer.*

| Quyền | Làm được gì |
|---|---|
| **Admin** | Mọi việc, gồm xem mẫu log, sửa cấu hình, quản lý user, Backup và Restore |
| **Viewer** | Xem sơ đồ, trạng thái, số liệu và báo cáo. Không sửa được gì, không xem được mẫu log và YAML |

Đổi quyền hoặc đặt lại mật khẩu của ai thì mọi phiên đăng nhập cũ của người đó bị thoát. Luôn phải còn ít nhất một Admin. Nên tạo hai tài khoản Admin cho hai người.

### Đổi mật khẩu và quên mật khẩu

**Đổi mật khẩu của mình:** bấm hình tròn có chữ cái đầu của tên bạn trên menu, điền phần đầu trang rồi bấm **Đổi mật khẩu**. Nút **Đăng xuất** cũng ở trang này.

<img src="images/account.webp" alt="Trang tài khoản của Admin.">

*Trang tài khoản của Admin.*

**Người khác quên mật khẩu:** Admin vào **Cài đặt**, **Quản lý user**, bấm **Đặt lại mật khẩu**.

**Admin quên mật khẩu:** ở màn hình đăng nhập, bấm **Quên mật khẩu**. Nhập tên đăng nhập, mật khẩu mới và `ADMIN_TOKEN` trong file `.env` trên máy chủ. Nếu nhập một tên chưa có, ứng dụng tạo Admin mới với tên đó.

<img src="images/forgot.webp" alt="Đặt lại mật khẩu bằng ADMIN_TOKEN." width="600">

*Đặt lại mật khẩu bằng ADMIN_TOKEN.*

Phiên đăng nhập kéo dài 12 giờ. Nhập sai 5 lần trong 1 phút thì phải chờ 1 phút.

## Phần E. Vận hành và xử lý sự cố

### Tra cứu log trên máy chủ

Log nằm trong các thư mục sau. Mỗi giờ một file, giờ trong tên file là **UTC**. Log lúc 06:00 giờ Việt Nam nằm trong file giờ `23` của ngày hôm trước.

```
/srv/sophos-logs/firewall/<tên nguồn>/firewall-2026-12-28-03.json.gz
/srv/sophos-logs/central/<tên nguồn>/central_event/central-2026-12-28-03.json.gz
```

Thư mục này chỉ cho root và user của ứng dụng đọc. Vì vậy phải mở shell root trước, nếu không dấu `*` không tìm thấy file:

```bash
sudo -i
doc() { for f in "$@"; do zcat "$f" 2>/dev/null; done; }
```

Dòng thứ hai tạo lệnh `doc` để đọc từng file một. File của giờ hiện tại chưa ghi xong, và `zcat` đọc nhiều file cùng lúc sẽ dừng ngay ở file đó, nên bỏ sót các file phía sau. Phần `fromjson?` trong các lệnh dưới đây bỏ qua dòng cuối còn dở.

Tìm theo IP nguồn:

```bash
doc /srv/sophos-logs/firewall/fw-ha-noi/firewall-2026-12-28-*.json.gz | jq -R 'fromjson? | select(.sophos.src_ip=="10.20.0.15")'
```

Tìm log IPS của mọi Firewall:

```bash
doc /srv/sophos-logs/firewall/*/firewall-*.json.gz | jq -cR 'fromjson? | select(.sophos.log_type=="IPS")'
```

Tìm Detection từ mức High:

```bash
doc /srv/sophos-logs/central/central-hq/central_detection/*.json.gz | jq -R 'fromjson? | select(.metadata.severity >= 0.6) | .metadata.title'
```

File của giờ hiện tại có thể chưa có log mới nhất. Đây là bình thường. Vector ghi hết phần còn lại sau 5 phút không có log mới.

### Backup và Restore

#### Tạo backup

Mở **Cài đặt**, **Backup và Restore**, đặt mật khẩu cho file, chọn **Kèm lịch sử metrics** nếu cần, rồi bấm **Tải backup**.

<img src="images/backup.webp" alt="Phần Backup và Restore, sau khi bấm Xem trước.">

*Phần Backup và Restore, sau khi bấm "Xem trước".*

File chứa toàn bộ cấu hình, secret, user và vị trí đang đọc của Central. **Quên mật khẩu của file thì không mở được.** File không gồm log, `.env` và `tls/`. Hãy cất thêm hai mục này ở nơi an toàn:

```bash
sudo tar czpf collector-env-tls.tgz .env tls
```

File này chứa khoá của CA và `ADMIN_TOKEN` ở dạng đọc được. Hãy chuyển ra khỏi máy chủ và mã hoá.

#### Restore trên máy mới

Hãy chuyển máy bằng Backup và Restore trên giao diện. Không chép thư mục `app-data` sang máy khác, vì máy đó không mở được cấu hình.

1. Lấy mã nguồn cùng phiên bản hoặc mới hơn, chép `tls/` cũ vào thư mục cài đặt `log-collector-for-sophos`. Có CA cũ thì Firewall không phải import lại.
2. Chạy `sudo ./setup.sh` rồi `docker compose up -d --build`.
3. Tạo một Admin tạm bằng `ADMIN_TOKEN` của máy mới.
4. Bấm tên của bạn, ở phần **Restore** chọn file, nhập mật khẩu và bấm **Xem trước**.
5. So sánh hai cột, rồi bấm **Restore, thay cấu hình hiện tại**.
6. Đăng nhập lại bằng tài khoản có trong file.

Restore thay toàn bộ cấu hình, secret và user. Nếu file backup cũ hơn 24 giờ, log Event và Alert của Central ở khoảng giữa có thể thiếu.

### Đẩy bù lên S3

Khi S3 thiếu log vì mất kết nối quá lâu hoặc vì S3 từ chối, giao diện ghi lại các giờ bị thiếu.

1. Sửa nguyên nhân trước, ví dụ trả lại quyền ghi. Mở đích S3 và bấm **Test bản đã lưu** để xác nhận.
2. Chờ giờ bị thiếu kết thúc thêm ít nhất 10 phút để file của giờ đó được đóng. Nếu file chưa đóng, giao diện báo "giờ chưa đóng file, hãy đẩy lại sau ít nhất 1 giờ".
3. Trong bảng của đích S3, bấm **Đẩy bù từ Local**.

<img src="images/backfill.webp" alt="Các giờ S3 thiếu log và nút Đẩy bù từ Local." width="600">

*Các giờ S3 thiếu log và nút "Đẩy bù từ Local".*

Ứng dụng tải nguyên file của từng giờ, nên một phần log có thể trùng. Hãy đẩy bù trước khi file trên máy chủ hết hạn lưu.

#### Chép tay file lên S3

Có hai trường hợp giao diện không ghi đúng giờ bị thiếu:

- S3 từ chối log đã chờ lâu trong buffer. Giờ thiếu thật có thể sớm hơn giờ được ghi lại.
- Vector khởi động lại khi buffer cũ của một đích [chưa gửi hết](#buffer-cũ-sau-khi-sửa-đích).

Khi đó hãy chép file của giờ bị thiếu bằng AWS CLI, với key có quyền ghi vào bucket. Chạy trong shell root (`sudo -i`), vì chỉ root đọc được thư mục log. Ngày trong đường dẫn S3 phải trùng với ngày trong tên file:

```bash
aws s3 cp /srv/sophos-logs/firewall/fw-ha-noi/firewall-2026-12-28-03.json.gz \
  s3://example-sophos-logs/prod/firewall-logs/source=fw-ha-noi/year=2026/month=12/day=28/
```

Log Central có thêm thư mục loại log ở cả hai nơi:

```bash
aws s3 cp /srv/sophos-logs/central/central-hq/central_event/central-2026-12-28-03.json.gz \
  s3://example-sophos-logs/prod/central-logs/source=central-hq/type=central_event/year=2026/month=12/day=28/
```

### Vá bảo mật

`security_patch.sh` vá container `web-collector`: gói Alpine hoặc Debian, Python và thư viện. Vector không khởi động lại, nên log Firewall không bị gián đoạn. Giao diện và việc kéo log Central dừng vài giây.

```bash
sudo ./security_patch.sh --scan
```

Lệnh trên chỉ quét. Để vá:

```bash
sudo ./security_patch.sh --patch
```

Lệnh này quét, build bản mới, chạy unit test, thay ứng dụng, theo dõi 2 phút rồi quét lại. Việc này có thể mất nhiều phút, tuỳ CPU và mạng. Nếu ứng dụng sau khi vá chạy lỗi, script tự khôi phục image trước đó.

- Cần khoảng 4 GB trống.
- Báo cáo nằm trong `security-reports/`. Xem `history.md` trước, rồi `summary.md` của từng lần chạy.
- Không tắt máy chủ trong lúc đang vá.
- Sau khi chạy `docker compose up -d --build`, ứng dụng trở về thư viện ban đầu của phiên bản. Hãy chạy lại `--patch`.

### Cập nhật ứng dụng

Các bản sửa lỗi có số phiên bản dạng 0.8.x. Bấm **Tải backup** trên giao diện trước, rồi chạy trong thư mục cài đặt `log-collector-for-sophos`:

```bash
git pull
sudo ./setup.sh
docker compose up -d --build
```

Chạy lại `setup.sh` không ghi đè cấu hình hay certificate đang có. Nếu bản mới đổi cấu hình container của Vector thì Vector khởi động lại, và log UDP tới trong vài giây đó bị mất.

**Nâng cấp từ bản 0.8.2:** container chuyển từ Debian sang Alpine. Cấu hình, tài khoản, log và hàng chờ giữ nguyên. Vector khởi động lại một lần. Muốn ở lại Debian thì nhập `debian` khi `setup.sh` hỏi. Nếu chạy `setup.sh` không qua terminal, hãy thêm dòng `BASE_OS=debian` vào `.env` trước.

Kiểm tra bằng `docker compose ps`, đăng nhập, và xem mỗi nguồn có log mới. Trang **Nhật ký** cho biết phiên bản đang chạy.

### Đổi certificate

**Dùng certificate của công ty.** Thay ba file trong `tls/server/`: `server.crt`, `server.key` và `ca.crt`. Chạy `sudo ./setup.sh` để đặt lại quyền, rồi khởi động lại:

```bash
sudo ./setup.sh
docker compose restart
```

Certificate này dùng cho cả giao diện và cổng 6514, nên Firewall gửi qua TLS phải tin CA mới.

**Cấp lại certificate từ CA có sẵn**, khi sắp hết hạn hoặc khi đổi tên DNS hay IP:

```bash
sudo sed -i 's/^COLLECTOR_FQDN=.*/COLLECTOR_FQDN=collector.example.com/' .env
sudo rm tls/server/server.crt
sudo ./setup.sh
docker compose up -d
docker compose restart
```

CA giữ nguyên nên Firewall không phải import lại. Khởi động lại Vector làm mất log UDP tới trong vài giây đó. Nếu một đích đang lỗi, hãy chờ gửi hết buffer rồi mới khởi động lại.

Giao diện cảnh báo khi certificate còn dưới 30 ngày.

### Đặt sau reverse proxy

Mặc định ứng dụng chỉ thấy IP của proxy. Khi đó mọi người dùng chung một IP, và một người nhập sai mật khẩu 5 lần có thể khoá đăng nhập của những người khác trong 1 phút. Để ứng dụng nhận đúng IP người dùng, đặt `FORWARDED_ALLOW_IPS` trong `.env` bằng IP của proxy mà container nhìn thấy:

- Proxy ở máy khác: IP của máy đó.
- Proxy trên cùng máy chủ: IP gateway của Docker network, xem bằng lệnh sau.

```bash
docker inspect -f '{{range .NetworkSettings.Networks}}{{println .Gateway}}{{end}}' "$(docker compose ps -q web-collector)" | grep -E '^[0-9]'
```

Sửa xong thì chạy `docker compose up -d`. Proxy phải gọi tới collector bằng HTTPS và gửi header `X-Forwarded-For` cùng `X-Forwarded-Proto`. Collector đã dùng cổng 443, nên proxy trên cùng máy phải dùng cổng hoặc IP khác. Cổng 514 và 6514 vẫn đi thẳng tới collector.

### Xử lý sự cố

Chưa rõ lỗi ở đâu thì chạy [diagnose.sh](#diagnosesh) trước.

| Hiện tượng | Cách xử lý |
|---|---|
| Không thấy log của một Firewall | Mở **Firewall chờ cho phép**, vì IP hoặc Device ID có thể đã đổi. Sau đó kiểm tra syslog server trên Firewall và đường mạng |
| Mất log UDP khi gửi dồn dập | Chạy lại `sudo ./setup.sh`, kiểm tra `sysctl -n net.core.rmem_max` từ 4194304 trở lên, rồi `docker compose restart vector`. Trong LXC thì đặt trên máy Proxmox. Vẫn mất thì chuyển sang TLS |
| Cổng 443, 514 hoặc 6514 bị chiếm | `sudo ss -lntup 'sport = :514'`. Tắt chương trình đang giữ cổng, thường là `rsyslog` |
| Permission denied ở thư mục log hoặc cấu hình | Chạy lại `sudo ./setup.sh` |
| Vector chưa nhận cấu hình mới | Xem mục [bên dưới](#vector-không-nạp-cấu-hình-mới). Trong lúc đó Vector vẫn chạy cấu hình cũ |
| Không ghi được dữ liệu vào `app-data` | Đĩa của máy chủ đầy hoặc sai quyền. Dọn đĩa xong thì ứng dụng tự ghi tiếp. Sai quyền thì chạy lại `sudo ./setup.sh` |
| `zcat` báo `unexpected end of file` | Xem mục [File log bị hỏng](#file-log-bị-hỏng) |
| Central bị từ chối, hoặc báo 403 | Kiểm tra credential còn hạn, đúng role và là cấp tenant. Chỉ Detection hoặc Case bị từ chối thì tenant có thể không có license XDR, hãy tắt loại đó |
| Central báo HTTP 400 lặp lại | Mở nguồn Central, mục **Nâng cao**, bấm **Lấy lại log cũ** |
| Cảnh báo Central hơn 20 giờ chưa sync | Sửa lỗi đang hiện trước mốc 24 giờ. Sau đó log cũ không lấy lại được |
| S3 báo `AccessDenied` | Kiểm tra bucket, prefix và `/*` trong `Resource` của policy |
| S3 báo `InvalidAccessKeyId` hoặc `SignatureDoesNotMatch` | Key đã bị xoá, bị tắt, hoặc chép sai |
| S3 báo `PermanentRedirect` | Sai region |
| S3 báo `RequestTimeTooSkewed` | Giờ máy chủ lệch. Chạy `sudo timedatectl set-ntp true` |
| Buffer S3 từ 80% | Khôi phục kết nối tới S3. Khi đầy, S3 thiếu log còn Local vẫn đủ, sau đó đẩy bù. Nếu Local đang tắt thì Vector ngừng nhận log |
| Báo buffer bị đầy hoặc S3 thiếu log sau khi `web-collector` tắt rất lâu hoặc bị dừng đột ngột | Tắt rất lâu thì ứng dụng có thể báo thiếu dù log đã tới đủ. Bị dừng đột ngột thì số log thiếu có thể bị đếm hai lần. Hãy so log của giờ đó trên S3 với bản Local trước khi đẩy bù, vì đẩy bù khi không thiếu chỉ tạo thêm log trùng |
| Đĩa log từ 90% | Ứng dụng xoá file cũ nhất. Hãy tăng dung lượng hoặc giảm số ngày lưu |
| Vector tự khởi động lại nhiều lần | Có thể thiếu RAM. Tăng `VECTOR_MEM_LIMIT` trong `.env`, rồi `docker compose up -d` |
| Không đọc được trạng thái container | Chạy lại `sudo ./setup.sh`, rồi `docker compose up -d` |
| `web-collector` không chạy được vì không mở được cấu hình đã lưu | Xem mục bên dưới |

#### Không mở được cấu hình đã lưu

Xem lỗi bằng `docker compose logs --tail 100 web-collector`. Nếu ứng dụng báo không mở được cấu hình đã lưu, Vector vẫn chạy với cấu hình cũ. Có file **Tải backup** thì làm như sau:

```bash
docker compose stop web-collector
sudo mv app-data "app-data.$(date +%F)" && sudo ./setup.sh
docker compose up -d web-collector
```

Sau đó tạo Admin tạm và Restore ngay từ file backup. Trong khoảng này log Firewall không được lưu, vì cấu hình đang trống. Không có file backup thì phải khai báo lại từ đầu.

#### Vector không nạp cấu hình mới

Sau khi bạn sửa cấu hình trên giao diện, xem log của Vector:

```bash
docker compose logs --tail 50 vector
```

- **Có dòng lỗi về cấu hình:** sửa lại đích hoặc nguồn vừa thay đổi theo nội dung lỗi.
- **Không có dòng nào về việc nạp lại (reload):** hệ thống file của máy chủ không báo cho Vector biết file đã đổi. Hãy cho Vector tự kiểm tra file mỗi 5 giây. Tạo file `docker-compose.override.yml` trong thư mục cài đặt:

```yaml
services:
  vector:
    command: ["--config", "/etc/vector/vector.yaml", "--watch-config", "--watch-config-method", "poll", "--watch-config-poll-interval-seconds", "5"]
```

Nếu `.env` có dòng `COMPOSE_FILE`, thêm `:docker-compose.override.yml` vào cuối dòng đó. Sau đó chạy `docker compose up -d`. Lệnh này tạo lại Vector, nên log UDP tới trong lúc đó bị mất.

#### File log bị hỏng

- **File của giờ hiện tại:** chưa ghi xong nên `zcat` báo `unexpected end of file`. Đây là bình thường.
- **File của giờ đã qua:** thường do Vector bị dừng đột ngột, ví dụ mất điện hoặc hết RAM. Phần log chưa kịp ghi và phần ghi sau đó trong cùng file có thể không đọc được. Các file khác không bị ảnh hưởng. Phần đọc được vẫn lấy ra bằng lệnh `doc` ở mục [Tra cứu log trên máy chủ](#tra-cứu-log-trên-máy-chủ).

Nếu S3 đang bật thì tìm phần log bị thiếu trên S3.

#### Buffer cũ sau khi sửa đích

Mỗi lần bạn sửa một đích, Vector tạo buffer mới với số cuối tên tăng lên, ví dụ từ `s3_firewall_r1` thành `s3_firewall_r2`. Buffer cũ tự gửi nốt phần còn lại.

**Đừng khởi động lại Vector khi buffer cũ chưa gửi hết**, vì phần còn lại sẽ không được gửi nữa. Xem dung lượng các buffer:

```bash
docker compose exec vector sh -c 'du -sh /var/lib/vector/buffer/v2/*'
```

Buffer cũ vẫn chiếm chỗ trên đĩa và không tự bị xoá. Chỉ xoá khi có đủ hai điều kiện:

1. Tên buffer không còn trong YAML ở bảng **Vector** trên giao diện.
2. Đích đó đã nhận đủ log.

Thay `s3_firewall_r1` bằng đúng tên cần xoá. Log trong buffer này **không khôi phục được** sau khi xoá:

```bash
docker compose exec vector rm -r /var/lib/vector/buffer/v2/s3_firewall_r1
```

Không dùng `docker compose down -v`, vì lệnh này xoá buffer chứa log chưa gửi.

### diagnose.sh

Dùng khi giao diện không mở được, hoặc khi không rõ lỗi ở đâu:

```bash
sudo ./diagnose.sh
```

Script không sửa cấu hình hay dữ liệu. Mỗi mục in ra **ĐẠT**, **CHÚ Ý** hoặc **LỖI**, kèm cách xử lý:

Ví dụ kết quả, rút gọn:

```text
== Cài đặt
ĐẠT   Có file .env
ĐẠT   Certificate còn hạn tới Mar 27 03:25:07 2029 GMT

== Máy chủ
ĐẠT   Đĩa của thư mục này đã dùng 13%
ĐẠT   Đĩa lưu log /srv/sophos-logs đã dùng 13%
ĐẠT   Đĩa của Docker đã dùng 13%
ĐẠT   Bộ đệm UDP tối đa 4194304 byte
ĐẠT   Đồng hồ đã đồng bộ

== Container
ĐẠT   docker-proxy đang chạy
ĐẠT   vector đang chạy
ĐẠT   web-collector đang chạy
ĐẠT   Cổng 514/udp đang mở
ĐẠT   Cổng 514/tcp đang mở
ĐẠT   Cổng 6514/tcp đang mở
ĐẠT   Cổng 443/tcp đang mở
ĐẠT   Cấu hình Vector hợp lệ
ĐẠT   UI trả lời
ĐẠT   App gọi được Vector
ĐẠT   Ra được Internet tới id.sophos.com
ĐẠT   Vector đã nhận 1018 gói UDP từ lúc khởi động
```

Kết quả được gom vào file `diagnose-<ngày giờ>.tar.gz` trong thư mục cài đặt `log-collector-for-sophos`. Secret đã được che, nhưng file vẫn có IP, username và nội dung log. Hãy xem lại trước khi gửi cho người khác.

## Phụ lục

### Cổng

| Cổng | Container | Mở ra ngoài |
|---|---|---|
| 443 TCP (trong container là 8443) | `web-collector` | Có |
| 514 UDP và TCP | `vector` | Có |
| 6514 TCP | `vector` | Có |
| 8080, 8686, 9598, 9599 | `vector` | Không, chỉ dùng giữa các container |
| 9100 | `web-collector` | Không, chỉ dùng giữa các container |
| 2375 | `docker-proxy` | Không, chỉ dùng giữa các container |

### File và thư mục

Đường dẫn bắt đầu bằng `/` là đường dẫn đầy đủ trên máy chủ. Các đường dẫn còn lại nằm trong thư mục cài đặt `log-collector-for-sophos`.

| Đường dẫn | Nội dung | Cần giữ kín |
|---|---|---|
| `.env` | `ADMIN_TOKEN`, `SESSION_SECRET` và cài đặt | Có |
| `app-data/state.json` | Cấu hình, secret đã mã hoá, user | Có |
| `app-data/history.db` | Số liệu báo cáo, sự cố, nhật ký thao tác | Có |
| `shared-config/vector.yaml` | Cấu hình Vector, **có secret của các đích ở dạng đọc được** | Có |
| `tls/ca.key` | Khoá của CA | Có |
| `tls/server/` | Certificate và khoá của máy chủ, `ca.crt` để cài lên Firewall | Có, trừ `ca.crt` và `server.crt` |
| `/srv/sophos-logs/` | Log đã lưu | Có |
| `security-reports/`, `security-snapshots/` | Kết quả quét và bản lưu `app-data` khi vá | Có |

### Biến trong .env

Sửa xong thì chạy `docker compose up -d`. Riêng các biến ghi chú bên dưới cần chạy `sudo ./setup.sh` trước.

| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `ADMIN_TOKEN` | Tạo Admin đầu tiên và cứu tài khoản | `setup.sh` sinh ra |
| `SESSION_SECRET` | Ký phiên đăng nhập. Đổi thì mọi người phải đăng nhập lại | `setup.sh` sinh ra |
| `LOCAL_LOG_DIR` | Thư mục log. Cần chạy `setup.sh` | `/srv/sophos-logs` |
| `BASE_OS` | Hệ điều hành trong container, `alpine` hoặc `debian`. Đổi thì chạy `docker compose up -d --build`, Vector sẽ khởi động lại | `setup.sh` hỏi |
| `VECTOR_MEM_LIMIT` | RAM tối đa của Vector | `2g` |
| `VECTOR_LOG` | Mức log của Vector | `info` |
| `COMPOSE_PROFILES` | `containers` để bật theo dõi container. Cần chạy `setup.sh` | `setup.sh` hỏi |
| `DOCKER_GID` | Nhóm sở hữu Docker socket | `setup.sh` điền |
| `COMPOSE_FILE` | Các file Compose được dùng | `setup.sh` điền khi là LXC |
| `REPORT_TIMEZONE` | Múi giờ chia ngày của báo cáo, chỉ nhận múi giờ lệch tròn giờ | `Asia/Ho_Chi_Minh` |
| `COLLECTOR_FQDN` | Tên DNS trong certificate. Đổi thì theo mục [Đổi certificate](#đổi-certificate) | `setup.sh` hỏi |
| `FORWARDED_ALLOW_IPS` | IP của reverse proxy | `127.0.0.1` |

### Lệnh thường dùng

Chạy trong thư mục cài đặt `log-collector-for-sophos`.

| Việc | Lệnh |
|---|---|
| Xem trạng thái | `docker compose ps` |
| Xem log của ứng dụng | `docker compose logs --tail 100 web-collector` |
| Xem log của Vector | `docker compose logs --tail 100 vector` |
| Khởi động lại giao diện, không ảnh hưởng log Firewall | `docker compose restart web-collector` |
| Áp dụng thay đổi trong `.env` | `docker compose up -d` |
| Dừng hệ thống, giữ dữ liệu | `docker compose down` |
| Kiểm tra toàn bộ | `sudo ./diagnose.sh` |
| Quét bảo mật | `sudo ./security_patch.sh --scan` |

### Phần chưa được thử

Bản 0.8 đã được kiểm tra với S3, Sophos API và các đích khác ở dạng giả lập. Các mục sau chưa được thử trên bản 0.8, nên hãy tự kiểm tra trước khi dùng chính thức:

- Gửi log và đẩy bù lên S3 thật, và chạy dài với batch S3 mặc định (15 phút hoặc 50 MB).
- S3 với IAM role, KMS key riêng và lifecycle rule.
- Splunk, Elasticsearch và máy nhận Syslog thật. Syslog qua UDP và TLS mới kiểm tra cấu hình.
- Secure log transmission từ Firewall thật, và cụm HA khi chuyển máy.
- Alert thật từ Sophos Central, và Case thay đổi trong lúc collector đang chạy.
- Tải cao kéo dài.
- Đĩa lưu log Local bị đầy.
- Khởi động lại máy chủ và mất điện đột ngột.
- Vá bằng `security_patch.sh`, và Restore sang một máy chủ khác.
- Nâng bộ đệm UDP trên máy Proxmox, và reverse proxy đứng trước giao diện.
- Trình duyệt Safari và Firefox, máy chủ ARM.

Đây không phải sản phẩm chính thức của Sophos.
