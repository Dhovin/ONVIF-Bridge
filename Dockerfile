# Stage 1: Grab official go2rtc binary
FROM ghcr.io/alexxit/go2rtc:latest AS go2rtc

# Stage 2: Build Go ONVIF Bridge binary
FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/onvif-bridge ./cmd/onvif-bridge

# Stage 3: Minimal Debian runtime image (glibc required for NVIDIA Container Toolkit / NVENC)
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ffmpeg iproute2 tzdata wget \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go2rtc /usr/local/bin/go2rtc /usr/local/bin/go2rtc
COPY --from=builder /out/onvif-bridge /usr/local/bin/onvif-bridge

ENV DATA_DIR=/data \
    WEB_PORT=8080 \
    GO2RTC_BIN=/usr/local/bin/go2rtc \
    GO2RTC_API_PORT=1984 \
    GO2RTC_RTSP_PORT=8554 \
    NETWORK_MODE=ports \
    BASE_ONVIF_PORT=8001 \
    HW_ACCEL=auto \
    NVIDIA_VISIBLE_DEVICES=all \
    NVIDIA_DRIVER_CAPABILITIES=compute,video,utility

VOLUME ["/data"]

EXPOSE 8080 8554 8001-8020 3702/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/onvif-bridge"]
