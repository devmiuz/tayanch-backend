FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

# Dependencies first: this layer is rebuilt only when requirements.txt changes.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Unprivileged user; /data holds the RSA key and is mounted as a volume.
RUN useradd --system --uid 10001 --no-create-home tayanch \
    && install -d -o tayanch -m 700 /data
USER tayanch
ENV TAYANCH_RSA_KEY_PATH=/data/rsa_private_key.pem
VOLUME /data

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

# One worker on purpose: rate-limit buckets, signature nonces and Arena rooms
# are kept in process memory.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
