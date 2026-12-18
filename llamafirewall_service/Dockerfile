FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LLAMAFIREWALL_SIDECAR_BIND_HOST=0.0.0.0 \
    LLAMAFIREWALL_SIDECAR_PORT=8080

WORKDIR /opt/llamafirewall

RUN addgroup --system --gid 10001 sidecar && \
    adduser --system --uid 10001 --gid 10001 --home /nonexistent sidecar

COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

COPY --chown=sidecar:sidecar config.py main.py scanner.py __init__.py ./

RUN mkdir -p /models && chown sidecar:sidecar /models

USER 10001:10001
VOLUME ["/models"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import os,urllib.request; r=urllib.request.Request('http://127.0.0.1:8080/health',headers={'X-Internal-API-Key':os.environ.get('LLAMAFIREWALL_SIDECAR_API_KEY','')}); urllib.request.urlopen(r,timeout=4).read()"]

CMD ["python", "main.py"]
