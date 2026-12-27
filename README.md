# Caju AI Gateway

Caju AI Gateway is an open-source guardrails gateway for LLM applications, coding agents, and developer teams. It sits between clients (Portkey, OpenCode, and OpenAI-compatible apps) and model providers such as Groq, OpenAI, Anthropic, OpenRouter, and other OpenAI-compatible APIs, and applies native guardrails before and after each model call.

## Architecture

```
Client (OpenCode / OpenAI-compatible SDK)
        |
        v
Portkey Gateway  --webhook-->  Caju AI Gateway API  -->  native guardrails
        |                              |
        v                              v
LLM provider                  Audit log + Monitoring
                                       ^
                                       |
                              Web portal (2FA TOTP, multi-tenant)
```

- **api**: FastAPI service that evaluates prompts and responses.
- **web**: React portal served by nginx; proxies `/api` and `/v1` to the API.
- **portkey**: Portkey Gateway that calls the Caju webhook on the request and response path.

## Open-source features

- **Gateway**: Portkey webhook (`/v1/portkey/webhook`), OpenCode, and LiteLLM-compatible endpoints (`/v1/guardrail`, `/v1/scan`).
- **Native guardrails**: prompt injection and jailbreak detection (PT-BR and English), secrets and credentials, URL safety, rate limits and consumption limits, content filter, output validation, and the OWASP LLM catalog.
- **Basic PII masking**: CPF, CNPJ, RG, CEP, phone, email, person names, credit cards, IP addresses, and other built-in Presidio entities.
- **Audit and monitoring**: PII-free event log, audit trail, dashboards, and Prometheus metrics.
- **Portal with 2FA**: password login plus TOTP second factor and recovery codes.
- **Basic multi-tenancy**: tenants, roles (`platform_admin`, `tenant_admin`, `tenant_app`), and per-tenant API keys. Demo tenants are generic (`default`, `acme-demo`).

## Quick start (local, under 5 minutes)

Requirements: Docker with the Compose plugin.

```bash
cp .env.example .env
# edit .env and replace the change-me placeholders
docker compose up -d --build
```

Then open the portal at http://localhost:8088. The Portkey Gateway listens on http://localhost:8787 and the API on http://127.0.0.1:8765.

Create the first platform admin (password is read from stdin):

```bash
docker compose exec -T api python -m guardrails.cli create-admin --email admin@example.com --role platform_admin --password-stdin <<< "choose-a-strong-password"
```

Optional demo tenants:

```bash
docker compose exec api python -m guardrails.cli seed-demo-tenants
```

## Deploy on a VPS with Terraform

A generic Terraform configuration for an Ubuntu LTS VPS (Hostinger provider), with a restrictive firewall, Docker, and automatic HTTPS through Caddy, lives in [infra/terraform](infra/terraform/README.md).

## Open-core note

This repository is the open-source core of Caju AI. Managed cloud engines, agent data governance, and enterprise compliance reporting are offered separately and are not part of this repository.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
