# Stage 1: Build #![no_std] Rust Kernel, Hardware Attestation Crate & Linux fanotify Sensor
FROM rust:1.83-alpine AS builder
WORKDIR /build
RUN apk add --no-cache musl-dev gcc
COPY rust_nostd_core/ ./rust_nostd_core/
COPY evocrypt_hw_attest/ ./evocrypt_hw_attest/
COPY evocrypt_fanotify_sensor.c ./
RUN cd rust_nostd_core && cargo test && cargo build --release
RUN cd evocrypt_hw_attest && cargo test && cargo build --release
RUN gcc -O2 -Wall -Wextra evocrypt_fanotify_sensor.c -o evocrypt_fanotify_sensor -lm

# Stage 2: Hardened Non-Root Production Runtime
FROM python:3.12-alpine AS runtime
RUN addgroup -S evocrypt && adduser -S evocrypt -G evocrypt
WORKDIR /app

COPY --from=builder /build/rust_nostd_core/target/release/libevocrypt_nostd_core.* /app/
COPY --from=builder /build/evocrypt_hw_attest/target/release/libevocrypt_hw_attest.* /app/
COPY --from=builder /build/evocrypt_fanotify_sensor /app/
COPY evocrypt_*.py run_sovereign_audit.py build_evocrypt_master_repo.py ./
COPY frontend/ ./frontend/

RUN mkdir -p /app/data && chown -R evocrypt:evocrypt /app \
    && chmod 500 /app/*.py /app/evocrypt_fanotify_sensor \
    && chmod 700 /app/data

USER evocrypt
ENV EVOCRYPT_HOST=0.0.0.0 EVOCRYPT_PORT=8080 PYTHONUNBUFFERED=1
EXPOSE 8080 8443 8088 9329/udp 9330

HEALTHCHECK --interval=15s --timeout=5s --retries=4 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/state', timeout=3)"

ENTRYPOINT ["python3", "evocrypt_dashboard_server.py"]
