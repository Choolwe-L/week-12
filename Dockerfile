# Hardened FitTrack API - production image
FROM python:3.12-slim AS base

# Security: run as an unprivileged user, no cache, minimal layers.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/app

# Install dependencies first (better layer caching).
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code only.
COPY app/ .

# Create and switch to a non-root user; give it a writable data dir.
RUN useradd --system --uid 10001 --home /srv/app fittrack \
    && mkdir -p /srv/app/data \
    && chown -R fittrack:fittrack /srv/app
USER fittrack

ENV PORT=8000 \
    HOST=0.0.0.0 \
    GUNICORN_PORT=8000
EXPOSE 8000

# Container healthcheck hits the app's /health endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"

# Production WSGI server (not the Flask dev server).
CMD ["gunicorn", "-c", "gunicorn.conf.py", "fitness_api:app"]
