FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WEB_CONCURRENCY=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY antifuzz ./antifuzz

RUN pip install --no-cache-dir ".[server]"

RUN useradd --create-home --uid 10001 antifuzz
USER antifuzz

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"

# One worker by default: with in-memory tracking, extra workers would each keep
# their own counters. Point RATELIMIT_STORAGE_URI at Redis and set a shared
# ANTIFUZZ_HASH_SALT before raising WEB_CONCURRENCY.
CMD ["gunicorn", \
     "--bind", "0.0.0.0:8000", \
     "--threads", "4", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "antifuzz:create_app()"]
