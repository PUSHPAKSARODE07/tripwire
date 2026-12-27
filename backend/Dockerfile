FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN useradd --no-create-home --uid 10001 tripwire && chown -R tripwire /srv
USER tripwire

EXPOSE 8000
# One worker: the free plan has 0.5 GB of memory and the database pool is small.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
