"""Gunicorn configuration for the hardened FitTrack API (production serving).

Run:  gunicorn -c gunicorn.conf.py fitness_api:app   (from the app/ directory)

preload_app runs the app factory once in the master so the database is seeded a
single time before workers fork (avoids a per-worker reseed race). In a real
deployment the database is a managed service and limits use a shared Redis
store (FITTRACK_RATELIMIT_STORAGE=redis://...), so multiple workers share state.
"""
import os

bind = f"0.0.0.0:{os.environ.get('GUNICORN_PORT', '8000')}"
workers = int(os.environ.get("GUNICORN_WORKERS", "2"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
timeout = 30
graceful_timeout = 30
keepalive = 5
preload_app = True
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOGLEVEL", "info")
# Do not advertise the server/version.
proc_name = "fittrack-api"
