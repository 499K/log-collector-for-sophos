# Đóng góp

Mở issue trước khi làm thay đổi lớn. Đừng đưa secret, file `.env` hoặc log thật vào issue, commit hay ảnh chụp. Lỗ hổng bảo mật thì báo riêng theo [SECURITY.md](SECURITY.md).

## Chạy unit test

Cần [uv](https://docs.astral.sh/uv/). Có Docker thì chạy thêm được các test phân tích log bằng Vector.

```bash
cd python-app
uv venv -p 3.14 && uv pip install --require-hashes -r requirements-dev.txt
.venv/bin/pytest
```

## Chạy thử toàn hệ thống

Dùng S3, Sophos API và webhook giả lập, mất khoảng 13 phút. Cần Linux, Docker với Compose từ 2.24.4 và quyền root. Bản đang chạy trên cùng máy không bị ảnh hưởng, chỉ có `net.core.rmem_max` của máy được nâng lên như khi cài thật.

```bash
sudo python3 e2e/run.py
```

## Sửa giao diện

`static/app.css` được build từ `tailwind.css`. Sau khi sửa class trong `static/index.html` hoặc `static/app.js`, chạy trong `python-app/`:

```bash
npm install --no-save tailwindcss@4.3.5 @tailwindcss/cli@4.3.5
npx @tailwindcss/cli -i tailwind.css -o static/app.css --minify
```

Xem hết các màn hình của một bản đang chạy, ở cỡ máy tính và iPhone. Script không đổi cấu hình và chỉ in lỗi. Ảnh nằm trong `/tmp/ui-shots` và có thể chứa dữ liệu thật:

```bash
read -rsp "Mật khẩu Admin: " PASSWORD; export PASSWORD
docker run --rm --network host --ipc host -e PASSWORD -e URL=https://127.0.0.1 \
  -v "$PWD/e2e/live-ui.js:/t/live-ui.js:ro" -v /tmp/ui-shots:/shots -w /t mcr.microsoft.com/playwright:v1.57.0-noble \
  sh -c "npm install --silent --no-save playwright@1.57.0 && node live-ui.js"
```

## Đổi phiên bản thư viện

Sửa `requirements.in`, rồi chạy trong `python-app/`. Thêm `--upgrade` để nâng cả thư viện gián tiếp.

```bash
uv pip compile --universal --python-version 3.14 --generate-hashes requirements.in -o requirements.txt
uv pip compile --universal --python-version 3.14 --generate-hashes -c requirements.txt requirements-dev.in -o requirements-dev.txt
```
