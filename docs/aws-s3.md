# Chuẩn bị Amazon S3

Hướng dẫn tạo bucket, cấp quyền và nối S3 vào collector. Thay các giá trị mẫu bằng của bạn:

| Mẫu | Ý nghĩa |
|---|---|
| `example-sophos-logs` | Tên bucket |
| `ap-southeast-1` | Region của bucket, nên gần máy chủ |
| `prod` | Prefix. Mỗi collector dùng một prefix riêng nếu chung bucket |
| `111122223333` | AWS account ID |

Các lệnh `aws` chạy bằng tài khoản quản trị AWS trên máy của bạn hoặc CloudShell, không chạy bằng key của collector. Làm trên AWS Console cũng được.

## 1. Tạo bucket

```bash
aws s3api create-bucket --bucket example-sophos-logs --region ap-southeast-1 \
  --create-bucket-configuration LocationConstraint=ap-southeast-1
```

Region `us-east-1` thì bỏ dòng `--create-bucket-configuration`.

- **Block Public Access:** giữ bật cả bốn mục (mặc định của bucket mới).
- **Mã hoá:** mặc định là SSE-S3, không phải làm gì thêm. Dùng KMS key riêng thì xem mục 5.
- Chỉ nên dùng bucket này cho log.

## 2. Cấp quyền ghi

Collector chỉ cần một quyền, kể cả cho nút **Test bản đã lưu** và **Đẩy bù**. Lưu thành `collector-write.json`:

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

Hai lỗi hay gặp ở `Resource`: thiếu `/*` ở cuối, và prefix khác với prefix nhập trên UI. Nếu không dùng prefix thì là `arn:aws:s3:::example-sophos-logs/*`.

Chọn **một** trong hai cách dưới đây.

### Cách A: IAM role, khi máy chủ là EC2

Không có key nào phải lưu hay đổi định kỳ, nên ưu tiên cách này. Lưu thành `ec2-trust.json`:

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

Lệnh cuối cần thiết vì container đi qua thêm một hop mới tới được metadata của EC2. Nếu máy đã có role khác, chỉ cần gắn `collector-write.json` vào role đó.

Khi dùng role, mọi container trên máy chủ này đều có thể lấy được quyền của role. Đừng gắn thêm quyền khác.

### Cách B: access key, khi máy chủ ở ngoài AWS

```bash
aws iam create-user --user-name sophos-log-collector
aws iam put-user-policy --user-name sophos-log-collector --policy-name s3-write --policy-document file://collector-write.json
aws iam create-access-key --user-name sophos-log-collector
```

- User này không cần đăng nhập Console.
- Nhập key thẳng vào UI. Đừng gửi qua chat, email hay lưu vào repo. App lưu key trong `app-data/state.json` và `shared-config/` trên máy chủ.

## 3. Nối vào collector

1. Bật **Local Storage** trước. S3 lỗi thì Local vẫn giữ đủ log để đẩy bù.
2. Trên sơ đồ, bấm **Amazon S3** rồi nhập Bucket, Region và Prefix.
3. Ở **Xác thực**, chọn **IAM role của máy chủ** hoặc **Access key**.
4. Lưu. App ghi thử `prod/_healthcheck/probe.txt`, S3 từ chối thì app không lưu và hiện mã lỗi.

Máy chủ cần ra Internet qua HTTPS (443) tới `s3.<region>.amazonaws.com` và `<bucket>.s3.<region>.amazonaws.com`.

S3 nhận log mỗi 15 phút, hoặc sớm hơn khi đủ lô 50 MB tính trong bộ nhớ. Vì vậy file đầu tiên xuất hiện chậm nhất khoảng 15 phút sau khi có log. File trên S3 thường nhỏ hơn 50 MB nhiều vì đã nén.

## 4. Kiểm tra và đọc log

```
prod/firewall-logs/source=<tên nguồn>/year=2026/month=12/day=25/<timestamp>-<uuid>.json.gz
prod/central-logs/source=<tên nguồn>/type=<central_event, central_audit…>/year=2026/month=12/day=25/<timestamp>-<uuid>.json.gz
prod/_healthcheck/probe.txt
```

Ngày trong đường dẫn là lúc Vector nhận log, tính theo **UTC**, không theo trường `when` của Sophos. Mỗi file là gzip, mỗi dòng một JSON.

Người đọc log nên có tài khoản riêng, đừng thêm quyền đọc cho collector:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-sophos-logs/prod/*" },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-sophos-logs",
      "Condition": { "StringLike": { "s3:prefix": "prod/*" } }
    }
  ]
}
```

```bash
aws s3 ls --recursive s3://example-sophos-logs/prod/firewall-logs/
aws s3 cp s3://example-sophos-logs/prod/firewall-logs/source=<tên nguồn>/year=2026/month=12/day=25/<file>.json.gz - | zcat | head
```

Với quyền trên, đường dẫn khi liệt kê phải có `prod/` (có dấu `/`). Liệt kê cả bucket sẽ bị `AccessDenied`.

## 5. Tuỳ chọn

### Tự xoá log cũ trên S3

App chỉ xoá log ở Local, không xoá trên S3. Đặt thời hạn bằng lifecycle rule. Ví dụ dưới đây xoá log sau 365 ngày, **không khôi phục được**, nên hãy sửa số ngày theo quy định của bạn trước. Lưu thành `lifecycle.json`:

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
aws s3api get-bucket-lifecycle-configuration --bucket example-sophos-logs   # xem rule đang có
aws s3api put-bucket-lifecycle-configuration --bucket example-sophos-logs --lifecycle-configuration file://lifecycle.json
```

- Lệnh `put` **thay toàn bộ** rule đang có của bucket.
- `AbortIncompleteMultipartUpload` dọn phần tải dở khi **Đẩy bù** một file lớn bị ngắt giữa chừng.
- Chuyển sang storage class rẻ hơn: mặc định S3 không chuyển object nhỏ hơn 128 KB, nên nguồn ít log sẽ không được lợi.
- Bucket bật Versioning thì `Expiration` chỉ ẩn object. Cần thêm `NoncurrentVersionExpiration` để xoá hẳn.

### Mã hoá bằng KMS key riêng

Đặt SSE-KMS làm mã hoá mặc định của bucket, app không cần cấu hình gì. Thêm statement này vào `collector-write.json`:

```json
{
  "Effect": "Allow",
  "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
  "Resource": "arn:aws:kms:ap-southeast-1:111122223333:key/<key-id>"
}
```

`kms:Decrypt` cần cho **Đẩy bù**, vì file lớn được tải lên thành nhiều phần. Key policy của KMS key cũng phải cho phép user hoặc role này. Người đọc log cần thêm `kms:Decrypt`.

## 6. Đổi access key

Khi sửa đích, phần log đang chờ trong buffer vẫn được gửi bằng key **cũ**. Xoá key cũ quá sớm thì phần đó bị S3 từ chối và mất trên S3.

1. Tạo key thứ hai: `aws iam create-access-key --user-name sophos-log-collector`.
2. Nhập key mới trên UI và lưu.
3. Đợi buffer cũ gửi hết, xem mục [Buffer cũ sau khi sửa đích](user-guide.md#buffer-cũ-sau-khi-sửa-đích).
4. Tắt key cũ: `aws iam update-access-key --user-name sophos-log-collector --access-key-id <key cũ> --status Inactive`.
5. Theo dõi một ngày, không có lỗi thì xoá: `aws iam delete-access-key --user-name sophos-log-collector --access-key-id <key cũ>`.

Nghi key bị lộ thì tắt key cũ ngay, rồi mới tạo key mới. Log thiếu trên S3 lấy lại bằng **Đẩy bù** nếu Local đang bật.

## 7. Lỗi thường gặp

| Lỗi | Cách xử lý |
|---|---|
| `AccessDenied` | Kiểm tra tên bucket, prefix và `/*` trong `Resource`. Bucket dùng KMS thì kiểm tra thêm quyền ở mục 5. Quyền vừa thêm có thể cần vài giây tới vài phút mới có hiệu lực |
| `InvalidAccessKeyId` | Key bị xoá, bị tắt hoặc chép sai Access key ID |
| `SignatureDoesNotMatch` | Chép sai Secret access key |
| `NoSuchBucket` | Sai tên bucket |
| `PermanentRedirect`, `AuthorizationHeaderMalformed` | Sai region |
| `RequestTimeTooSkewed` | Giờ máy chủ lệch quá nhiều. Bật đồng bộ giờ: `sudo timedatectl set-ntp true` |
| `Unable to locate credentials` | Chọn IAM role nhưng EC2 chưa gắn role, hoặc hop limit còn là 1 |
| UI báo S3 thiếu log | Sửa nguyên nhân rồi bấm **Đẩy bù** ở bảng của đích S3 |

## Tài liệu AWS

- [Quyền cho multipart upload](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)
- [SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)
- [Hop limit của instance metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html)
- [Lifecycle rule](https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html)
