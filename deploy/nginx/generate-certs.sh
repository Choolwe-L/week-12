#!/usr/bin/env bash
# Generate a self-signed cert for LOCAL testing only. In production use a CA
# (e.g. Let's Encrypt / your cloud's managed certificate), never a self-signed one.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout certs/privkey.pem -out certs/fullchain.pem \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
echo "[+] Self-signed cert written to deploy/nginx/certs/ (local use only)."
