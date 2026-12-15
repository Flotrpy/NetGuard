# NetGuard API (FastAPI). Build from this directory: docker build -t netguard-api backend
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml alembic.ini ./
COPY netguard ./netguard
COPY alembic ./alembic
RUN pip install ".[ai]"

# Run as an unprivileged user; all state lives in /data (mount a volume there).
RUN useradd --create-home --uid 10001 netguard \
    && mkdir -p /data && chown netguard /data
USER netguard

ENV NETGUARD_ENV=production \
    NETGUARD_DATA_DIR=/data \
    NETGUARD_DATABASE_URL=sqlite:////data/netguard.db \
    NETGUARD_EMBEDDED_WORKER=true

VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"
CMD ["uvicorn", "netguard.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
