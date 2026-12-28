# Đề xuất triển khai Sophos Log Collector

Giải pháp thu thập, lưu trữ dài hạn và chuyển tiếp log của Sophos Firewall và Sophos Central trên hạ tầng của Quý khách.

## Tóm tắt

Log của Sophos Firewall và Sophos Central là nguồn thông tin cần thiết khi điều tra sự cố. SIEM API của Sophos Central chỉ cung cấp Event và Alert của 24 giờ gần nhất, còn Firewall gửi log theo thời gian thực tới một hệ thống tiếp nhận bên ngoài. Vì vậy, Quý khách cần một hệ thống riêng để tiếp nhận và lưu trữ các log này.

Sophos Log Collector nhận log từ Sophos Firewall, lấy log từ Sophos Central, lưu trên máy chủ của Quý khách và lưu dài hạn trên Amazon S3. Hệ thống cũng chuyển tiếp log tới Splunk, Elasticsearch, máy chủ Syslog hoặc HTTP khi có nhu cầu.

| Hạng mục | Nội dung |
|---|---|
| **5 loại log** | Từ Sophos Central: Event, Alert, Detection, Audit và Case |
| **14 ngày** | Lưu trên máy chủ theo mặc định, điều chỉnh từ 1 đến 365 ngày |
| **5 loại đích** | Ngoài máy chủ: Amazon S3, Splunk, Elasticsearch, Syslog và HTTP |
| **1 máy chủ** | Linux, từ 4 GB RAM, chạy trên nền Docker |

Chúng tôi đề xuất triển khai thí điểm với một Firewall và một tenant Sophos Central, nghiệm thu theo các tiêu chí ở cuối tài liệu, sau đó mở rộng cho các nguồn còn lại.

## Bối cảnh và nhu cầu

- **Lưu log của Sophos Central lâu hơn.** SIEM API chỉ trả Event và Alert của 24 giờ gần nhất, nên log cần được lấy về định kỳ và lưu riêng.
- **Tiếp nhận log của Firewall liên tục.** Firewall gửi log qua Syslog. Hệ thống tiếp nhận cần phân biệt được từng thiết bị và quản lý được dung lượng lưu trữ.
- **Tập trung log về một nơi.** Log từ nhiều Firewall và nhiều tenant cần được đưa về một nơi để thuận tiện cho việc tra cứu và phân tích.
- **Phát hiện sớm khi log bị gián đoạn.** Người quản trị cần được cảnh báo khi một nguồn ngừng gửi log hoặc một đích không nhận được log.

## Giải pháp

Sophos Log Collector gồm hai thành phần chạy trên cùng một máy chủ:

- **Bộ xử lý log** sử dụng phần mềm Vector để nhận, phân tích và gửi log tới các đích.
- **Giao diện quản trị** dùng để cấu hình và theo dõi hệ thống trên trình duyệt. Thành phần này cũng lấy log từ Sophos Central, xoá log hết hạn lưu và gửi cảnh báo.

![Log từ Sophos Firewall đi vào bộ xử lý log qua Syslog. Giao diện quản trị lấy log từ Sophos Central rồi chuyển cho bộ xử lý log. Bộ xử lý log gửi tới đĩa của máy chủ, Amazon S3 và các đích khác](images/proposal-flow.svg)

*Đường đi của log.*

Mỗi đích có một hàng chờ riêng trên đĩa. Khi một đích mất kết nối, log được giữ trong hàng chờ và gửi tiếp khi kết nối trở lại. Nếu hàng chờ của Amazon S3 đầy, hệ thống ghi nhận những giờ bị thiếu log để người quản trị gửi bổ sung từ bản lưu trên máy chủ.

<img src="images/dashboard.webp" alt="Màn hình chính: nguồn log ở bên trái, bộ xử lý log ở giữa, các đích ở bên phải.">

*Màn hình chính: nguồn log ở bên trái, bộ xử lý log ở giữa, các đích ở bên phải.*

## Tính năng

### Thu thập

- **Nhận log từ Sophos Firewall** qua Syslog bằng UDP, TCP hoặc TLS. Quý khách có thể chọn TLS để mã hoá log trên đường truyền.
- **Kiểm soát thiết bị gửi log** theo địa chỉ IP và Device ID. Log của thiết bị chưa được cho phép bị chặn, và thiết bị được hiển thị để người quản trị xem xét.
- **Lấy log từ Sophos Central** qua API, với năm loại log bật hoặc tắt độc lập. Một hệ thống phục vụ được nhiều tenant. Detection và Case yêu cầu license XDR hoặc MDR.

<img src="images/firewall-pending.webp" alt="Thông tin và mẫu log của một Firewall đang chờ người quản trị cho phép." width="600">

*Thông tin và mẫu log của một Firewall đang chờ người quản trị cho phép.*

### Lưu trữ

- **Lưu trên máy chủ** thành file nén theo từng giờ và từng nguồn. Số ngày lưu được đặt riêng cho từng nguồn, phù hợp với nhu cầu tra cứu.
- **Lưu dài hạn trên Amazon S3**, sắp xếp theo nguồn và ngày. Hệ thống chỉ cần quyền ghi vào bucket, không cần quyền đọc hoặc xoá.
- **Quản lý dung lượng đĩa** bằng cách tự động xoá file hết hạn lưu. Khi đĩa gần đầy, file cũ nhất được xoá trước hạn để hệ thống tiếp tục ghi log mới.

### Chuyển tiếp

- **Gửi log tới hệ thống phân tích** hiện có của Quý khách qua Splunk HEC, Elasticsearch, Syslog hoặc HTTP, hoặc tới một bucket S3 khác.
- **Chọn nguồn cho từng đích**: tất cả các nguồn, chỉ Firewall, chỉ Sophos Central, hoặc từng nguồn cụ thể. Mỗi hệ thống nhờ đó chỉ nhận phần log cần thiết.

### Giám sát và vận hành

- **Cảnh báo** trên giao diện và qua webhook khi Firewall ngừng gửi log, đích gửi lỗi, đĩa gần đầy, certificate sắp hết hạn hoặc việc lấy log từ Sophos Central bị gián đoạn.
- **Báo cáo** theo ngày, tuần và tháng về số log của từng nguồn, tình trạng của từng đích và các sự cố. Báo cáo tải được dưới dạng CSV hoặc in ra PDF.
- **Sao lưu và khôi phục cấu hình** bằng một file được bảo vệ bằng mật khẩu.
- **Cập nhật bảo mật** cho giao diện quản trị bằng công cụ đi kèm, trong khi bộ xử lý log vẫn tiếp tục nhận log từ Firewall.

<img src="images/report.webp" alt="Báo cáo ngày: kết luận, số log theo từng nguồn và tình trạng lưu trữ trên máy chủ.">

*Báo cáo ngày: kết luận, số log theo từng nguồn và tình trạng lưu trữ trên máy chủ.*

## Bảo mật

### Biện pháp bảo vệ

- **Truy cập:** giao diện quản trị sử dụng HTTPS. Mỗi người dùng có tài khoản riêng, được quản lý trong hệ thống. Việc đăng nhập bị tạm khoá sau nhiều lần nhập sai mật khẩu.
- **Phân quyền:** quyền **Admin** quản trị toàn bộ hệ thống, quyền **Viewer** chỉ xem.
- **Nhật ký thao tác:** các thay đổi cấu hình được ghi lại cùng tên người dùng, thời điểm và địa chỉ IP.
- **Thông tin xác thực:** mật khẩu và key của các kết nối được mã hoá trong file cấu hình của giao diện quản trị. File sao lưu được mã hoá bằng mật khẩu do người quản trị đặt.

### Khuyến nghị cho Quý khách

- Chỉ cho phép truy cập giao diện quản trị từ mạng nội bộ hoặc qua VPN.
- Giới hạn quyền root trên máy chủ. Bộ xử lý log cần đọc trực tiếp thông tin xác thực của các đích, nên người có quyền này cũng đọc được các thông tin đó.
- Sử dụng TLS khi log được truyền qua mạng không tin cậy.
- Kiểm tra và cập nhật bảo mật định kỳ.

## Yêu cầu hạ tầng

Hệ thống được thiết kế để chạy trên một máy chủ Linux, vật lý hoặc ảo.

| Hạng mục | Yêu cầu |
|---|---|
| Máy chủ | Linux, ít nhất 4 GB RAM, có Docker Engine và Docker Compose v2 chạy bằng quyền root |
| Đĩa cho hàng chờ | Ít nhất 15 GB trống ở phân vùng chứa dữ liệu Docker |
| Đĩa lưu log | Ổ đĩa hoặc phân vùng riêng, dung lượng theo công thức bên dưới |
| Kết nối vào | Cổng 443 cho giao diện quản trị, cổng 514 và 6514 cho Syslog từ Firewall |
| Kết nối ra | HTTPS tới Sophos và Amazon S3, và kết nối tới các đích được chọn |
| Tên DNS | Một tên DNS nội bộ trỏ tới máy chủ |
| Sophos Central | API credential cấp tenant cho từng tenant |
| Amazon S3 | Một bucket và quyền ghi vào bucket đó |

**Dung lượng đĩa lưu log** = dung lượng log gốc mỗi ngày × số ngày lưu ÷ tỷ lệ nén × 1,3.

Ví dụ, với 20 GB log mỗi ngày, lưu 30 ngày và tỷ lệ nén giả định là 6 lần, dung lượng cần thiết khoảng 130 GB. Con số này được tính lại theo số liệu thực tế trong giai đoạn thí điểm.

Chi phí Amazon S3 phụ thuộc vào dung lượng, số lượng request và thời gian lưu, được tính theo bảng giá của AWS.

## Các bước triển khai

1. **Chuẩn bị.** Bố trí máy chủ, tên DNS, phân vùng lưu log và quy tắc mở cổng. Thống nhất số ngày lưu và người giữ quyền Admin.
2. **Thí điểm.** Cài đặt hệ thống, kết nối một Firewall và một tenant Sophos Central. Đo dung lượng log trong một đến hai ngày và điều chỉnh kích thước đĩa.
3. **Kết nối lưu trữ dài hạn.** Tạo bucket S3 và cấp quyền ghi. Đối chiếu log trên S3 với bản lưu trên máy chủ.
4. **Thiết lập giám sát.** Kết nối webhook với hệ thống cảnh báo của Quý khách, bao gồm tín hiệu định kỳ để phát hiện khi máy chủ ngừng hoạt động.
5. **Nghiệm thu.** Kiểm tra hệ thống theo các tiêu chí bên dưới.
6. **Mở rộng và bàn giao.** Kết nối các nguồn và đích còn lại. Bàn giao quy trình sao lưu, cập nhật bảo mật và theo dõi báo cáo.

### Tiêu chí nghiệm thu

- Log của mỗi nguồn được ghi trên máy chủ và trên Amazon S3, báo cáo ngày không có giờ thiếu log.
- Số log nhận được trong giờ cao điểm khớp với số log mà Firewall gửi.
- Gửi bổ sung log lên Amazon S3 thành công sau khi kết nối bị ngắt.
- Khôi phục cấu hình từ file sao lưu trên một máy chủ khác thành công.
- Cảnh báo kiểm tra tới đúng người phụ trách.
- Hệ thống tiếp tục nhận log sau khi khởi động lại máy chủ.

Hướng dẫn chi tiết cho từng bước có trong [Hướng dẫn triển khai và sử dụng](user-guide.md).

Đây không phải sản phẩm chính thức của Sophos.
