FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ZV_DB_PATH=/data/zero_vault.db

WORKDIR /app

# Install optional native AES-256-GCM cryptography backend
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md LICENSE ./
COPY zero_vault ./zero_vault

# Run as dedicated non-root user
RUN useradd --create-home --shell /usr/sbin/nologin zerovault \
    && mkdir -p /data \
    && chown -R zerovault:zerovault /app /data

USER zerovault

EXPOSE 8443
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/health', timeout=3)" || exit 1

ENTRYPOINT ["python3", "-m", "zero_vault"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8443", "--db", "/data/zero_vault.db"]
