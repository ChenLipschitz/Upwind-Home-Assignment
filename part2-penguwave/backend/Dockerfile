# Backend: FastAPI on Python 3.14, run as a non-root user. Build context: part2-penguwave/
# Base image pinned by digest (python:3.14-slim); update the digest deliberately, not by accident.
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app/backend

# requirements.lock pins every package, transitive ones included, with its SHA-256: a changed or
# substituted file on the index fails the build. Regenerate it after editing requirements.txt:
#   pip-compile --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url -o requirements.lock requirements.txt
COPY backend/requirements.lock .
RUN pip install --require-hashes --no-deps -r requirements.lock && useradd --system --uid 10001 penguwave

COPY data/mock_events.json data/seed_users.json /app/data/
COPY backend/app ./app

USER penguwave
EXPOSE 3001
# /api/health needs no session or database; anything but 200 fails the check.
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD ["python", "-c", "import http.client as h; c = h.HTTPConnection('127.0.0.1', 3001, timeout=2); c.request('GET', '/api/health'); assert c.getresponse().status == 200"]
CMD ["python", "-m", "app"]
