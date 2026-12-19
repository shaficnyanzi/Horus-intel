# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
COPY pyproject.toml requirements.txt README.md horus_intel.py cloud_sentinel.py ./
COPY cti ./cti

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /opt/venv/bin/pip install --no-cache-dir --no-deps .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 horus \
    && useradd --uid 10001 --gid horus --create-home --shell /usr/sbin/nologin horus \
    && mkdir -p /data /reports /backups \
    && chown -R horus:horus /data /reports /backups

WORKDIR /data
COPY --from=builder /opt/venv /opt/venv

USER 10001:10001
VOLUME ["/data", "/reports", "/backups"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/readyz', timeout=3).read()"]

ENTRYPOINT ["horus-intel"]
CMD ["ui", "--db", "/data/threat_intel.db", "--host", "0.0.0.0", "--port", "8765", "--no-browser"]
