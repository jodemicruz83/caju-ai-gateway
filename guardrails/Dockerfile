# Caju Guardrails v6.1 — API image (no static dashboard)
# Build from repository root: docker compose -f guardrails/docker-compose.yml build
#
# Build args for the spaCy models:
#   INCLUDE_PT_MODEL=true   (default) SaaS/VPS image with pt_core_news_sm==3.8.0 embedded.
#   INCLUDE_PT_MODEL=false  on-prem "cliente" image: the pt model (CC BY-SA 4.0) is not
#                           embedded; it is downloaded from the official release at startup
#                           (CAJU_DOWNLOAD_PT_MODEL=1) and startup fails clearly if it cannot.
#   INCLUDE_EN_MODEL=false  (default) no English spaCy model; the pt model serves the "en" code.
#   INCLUDE_EN_MODEL=true   embeds en_core_web_sm==3.8.0 (full variant).
FROM python:3.12-slim-bookworm AS builder

ARG INCLUDE_PT_MODEL=true
ARG INCLUDE_EN_MODEL=false
ARG PT_MODEL_VERSION=3.8.0
ARG EN_MODEL_VERSION=3.8.0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

COPY guardrails/pyproject.toml guardrails/README.md LICENSE ./
COPY guardrails/guardrails ./guardrails

# boto3 is optional (dynamodb extra) and is not installed in the default image
RUN pip install . \
    && if [ "$INCLUDE_PT_MODEL" = "true" ]; then \
         pip install "https://github.com/explosion/spacy-models/releases/download/pt_core_news_sm-${PT_MODEL_VERSION}/pt_core_news_sm-${PT_MODEL_VERSION}-py3-none-any.whl"; \
       fi \
    && if [ "$INCLUDE_EN_MODEL" = "true" ]; then \
         pip install "https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-${EN_MODEL_VERSION}/en_core_web_sm-${EN_MODEL_VERSION}-py3-none-any.whl"; \
       fi

# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS final

ARG INCLUDE_PT_MODEL=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    GUARDRAILS_PROFILE=lgpd \
    CAJU_ENV=production \
    CAJU_EVENTS_DB=/app/data/guardrail_events.sqlite \
    CAJU_GUARDRAILS_DB=/app/data/guardrails.sqlite \
    PORT=8765

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY guardrails/guardrails ./guardrails
COPY guardrails/config ./config
COPY guardrails/entrypoint.sh /app/entrypoint.sh
COPY LICENSE THIRD_PARTY_NOTICES.md /app/

RUN groupadd --system --gid 10001 caju \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin caju \
    && mkdir -p /app/data \
    && chown -R caju:caju /app \
    && chmod +x /app/entrypoint.sh

# on-prem variant (INCLUDE_PT_MODEL=false): download the pinned pt model at startup
RUN if [ "$INCLUDE_PT_MODEL" != "true" ]; then echo "export CAJU_DOWNLOAD_PT_MODEL=1" > /etc/profile.d/caju-model.sh; fi
ENV CAJU_DOWNLOAD_PT_MODEL=0

USER 10001

VOLUME ["/app/data"]

EXPOSE 8765

HEALTHCHECK --interval=15s --timeout=5s --start-period=120s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health')"]

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "guardrails.app:app", "--host", "0.0.0.0", "--port", "8765"]