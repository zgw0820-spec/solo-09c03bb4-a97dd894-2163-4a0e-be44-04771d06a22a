FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY mmdb ./mmdb
COPY policy ./policy
COPY server.py ./

RUN useradd --system --uid 10001 policy \
    && mkdir -p /data \
    && chown policy /data
USER policy

EXPOSE 8080
VOLUME /data

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"

CMD ["python3", "server.py", "--host", "0.0.0.0", "--port", "8080", "--data-dir", "/data"]
