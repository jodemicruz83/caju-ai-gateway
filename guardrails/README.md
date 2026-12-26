# Caju AI Gateway — backend

FastAPI service that applies native guardrails to LLM traffic.

## Pipeline

Normalization (NFKC, homoglyphs, invisible characters, ftfy) -> deterministic detectors (prompt injection, secrets, URL safety, behavioral anomaly, output handling, Presidio PII) -> policy -> mask or block.

Main endpoint: `POST /v1/guardrail` (aliases `/v1/scan` and `/beta/litellm_basic_guardrail_api`). Portkey calls `POST /v1/portkey/webhook`. Per-key rate limit: `CAJU_RATE_LIMIT` (default `120/minute`). OWASP catalog: `GET /api/catalog`.

## Run locally

From the repository root:

```bash
cp .env.example .env
docker compose up -d --build
```

- Web portal: http://localhost:8088
- API: http://127.0.0.1:8765
- Portkey Gateway: http://localhost:8787

## Tests

```bash
cd guardrails
pip install -r requirements.txt pytest
pytest
```

## Multi-tenancy

On first start the API registers the `platform_admin` key from `CAJU_BOOTSTRAP_ADMIN_KEY` (stored as a hash). Use `POST /api/platform/tenants` and `POST /api/platform/tenants/{id}/keys` to issue `tenant_admin` and `tenant_app` keys.

License: Apache-2.0. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
