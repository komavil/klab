# klab backend — API FastAPI + worker (même image, CMD distinct)
# SPDX-License-Identifier: AGPL-3.0-or-later
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY app/ /app/app/
COPY labs.yaml /app/labs.yaml
COPY migrations/ /app/migrations/

# Utilisateur non-root dédié ; /data (secrets + vignettes) inscriptible.
RUN groupadd -g 10020 klab \
 && useradd -u 10020 -g 10020 -M -d /app -s /usr/sbin/nologin klab \
 && mkdir -p /data /data/thumbnails && chown -R 10020:10020 /app /data
USER 10020:10020

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

# API par défaut. Le service worker surcharge la commande (voir docker-compose).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
