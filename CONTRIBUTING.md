# Đóng góp

Mở issue trước khi làm thay đổi lớn. Đừng đưa secret, file `.env` hoặc log thật vào issue, commit hay ảnh chụp. Lỗ hổng bảo mật thì báo riêng theo [SECURITY.md](SECURITY.md).

## Chạy unit test

Cần [uv](https://docs.astral.sh/uv/). Có Docker thì chạy thêm được các test phân tích log bằng Vector.

```bash
cd python-app
uv venv -p 3.14 && uv pip install --require-hashes -r requirements-dev.txt
.venv/bin/pytest
```

## Sửa giao diện

`static/app.css` được build từ `tailwind.css`. Sau khi sửa class trong `static/index.html` hoặc `static/app.js`, chạy trong `python-app/`:

```bash
npm install --no-save tailwindcss@4.3.5 @tailwindcss/cli@4.3.5
npx @tailwindcss/cli -i tailwind.css -o static/app.css --minify
```

## Đổi phiên bản thư viện

Sửa `requirements.in`, rồi chạy trong `python-app/`. Thêm `--upgrade` để nâng cả thư viện gián tiếp.

```bash
uv pip compile --universal --python-version 3.14 --generate-hashes requirements.in -o requirements.txt
uv pip compile --universal --python-version 3.14 --generate-hashes -c requirements.txt requirements-dev.in -o requirements-dev.txt
```
