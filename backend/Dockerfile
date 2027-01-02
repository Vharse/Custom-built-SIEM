
#FROM node:22-bookworm-slim AS frontend-builder
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend-builder
WORKDIR /vharse-platform

COPY package*.json ./
RUN npm ci

COPY frontend/ ./frontend/

RUN npx tailwindcss -i ./frontend/resources/css/input.css -o ./frontend/resources/css/output.css --minify

FROM python@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0 AS backend-builder
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /vharse-platform

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /vharse-platform/backend/.venv
ENV PATH="/vharse-platform/backend/.venv/bin:$PATH"

COPY backend/requirements.txt ./backend/
RUN pip install --upgrade pip && \
    pip install --no-cache-dir --timeout=300 --retries 10 -r backend/requirements.txt

FROM python@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /vharse-platform/backend

COPY --from=backend-builder /vharse-platform/backend/.venv /vharse-platform/backend/.venv

COPY backend/ /vharse-platform/backend/

COPY alembic/ /vharse-platform/alembic/
COPY alembic.ini* /vharse-platform/

COPY --from=frontend-builder /vharse-platform/frontend/ /vharse-platform/frontend/

RUN mkdir -p /vharse-platform/backend/frontend

ENV PATH="/vharse-platform/backend/.venv/bin:$PATH"
ENV PYTHONPATH=/vharse-platform:/vharse-platform/backend

RUN useradd -m vharse_user && chown -R vharse_user:vharse_user /vharse-platform
USER vharse_user

#CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
