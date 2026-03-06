# Stage 1: Build cryptography wheel
FROM python:3.11-slim AS builder

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Final image
FROM python:3.11-slim

RUN groupadd -r app && useradd -r -g app app

COPY --from=builder /install /usr/local

WORKDIR /app
RUN mkdir -p /data

COPY mqtt_proxy.py .

USER app

EXPOSE 8883

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import socket,sys; s=socket.socket(); s.settimeout(2); \
    (s.connect(( '127.0.0.1', 8883 )), s.close()) if True else sys.exit(1)" || exit 1

CMD ["python", "-u", "mqtt_proxy.py", "/data/mqtt_proxy.ini"]
