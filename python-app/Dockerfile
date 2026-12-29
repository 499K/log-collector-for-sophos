# alpine hoặc debian, lấy từ .env.
ARG BASE_OS=alpine
# security_patch.sh truyền phiên bản mới hơn vào hai biến này. Để trống thì dùng image Python ghim bên dưới.
ARG PYTHON_IMAGE=
ARG UV_IMAGE=astral/uv:0.14.0

FROM python:3.14.11-alpine3.25 AS alpine
FROM python:3.14.11-slim-trixie AS debian
FROM ${PYTHON_IMAGE:-$BASE_OS} AS python

FROM ${UV_IMAGE} AS uv

FROM python AS tools
COPY --from=uv /uv /usr/local/bin/uv

FROM tools AS deps
WORKDIR /app
COPY requirements.txt .
RUN uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python --no-cache --require-hashes -r requirements.txt

FROM deps AS deps-test
COPY requirements-dev.txt .
RUN uv pip install --python /app/.venv/bin/python --no-cache --require-hashes -r requirements-dev.txt

FROM python AS runtime
# Đổi giá trị thì Docker không dùng lại lớp cũ, nên bản vá mới của Alpine hoặc Debian được cài.
ARG PATCH_DATE=
# Image chạy không cần pip. Bỏ đi thì bớt một chỗ có lỗ hổng.
RUN echo "$PATCH_DATE" \
    && if [ -f /etc/alpine-release ]; then \
        apk upgrade --no-cache \
        && addgroup -g 65532 nonroot \
        && adduser -D -H -u 65532 -G nonroot -s /sbin/nologin nonroot; \
    else \
        apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
        && groupadd -g 65532 nonroot \
        && useradd -u 65532 -g 65532 -M -s /usr/sbin/nologin nonroot; \
    fi \
    && pip uninstall -y --root-user-action=ignore pip && rm -rf /usr/local/lib/python3.*/ensurepip
WORKDIR /app
COPY --from=deps /app/.venv /app/.venv
COPY --chown=nonroot:nonroot *.py ./
COPY --chown=nonroot:nonroot static ./static
USER nonroot
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
# Bắt buộc 1 worker: background task và state nằm trong RAM.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8443", "--workers", "1", "--no-access-log", "--ssl-certfile", "/app/tls/server.crt", "--ssl-keyfile", "/app/tls/server.key"]

# Cùng image chạy, thêm pytest. Mã nguồn được mount vào lúc chạy test.
FROM runtime AS test
COPY --from=deps-test /app/.venv /app/.venv
CMD ["pytest", "-q", "-p", "no:cacheprovider", "/src/python-app"]
