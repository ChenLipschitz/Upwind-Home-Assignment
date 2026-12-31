# Backend: FastAPI on Python 3.14, run as a non-root user. Build context: part2-penguwave/
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app/backend

COPY backend/requirements.txt .
RUN pip install -r requirements.txt && useradd --system --uid 10001 penguwave

COPY data/mock_events.json /app/data/mock_events.json
COPY backend/app ./app

USER penguwave
EXPOSE 3001
# Any HTTP answer (even 401) means the app is up; only a connection error fails.
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD ["python", "-c", "import http.client as h; c = h.HTTPConnection('127.0.0.1', 3001, timeout=2); c.request('GET', '/api/auth/me'); c.getresponse()"]
CMD ["python", "-m", "app"]
