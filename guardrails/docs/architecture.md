# Architecture — Caju AI `llm-guardrails-lite`

## Overview

Produto **Caju AI**: a **stateless guardrails sidecar** sits beside the LiteLLM AI Gateway. Every chat completion passes through **policy-driven PII detection** (Presidio) and **lightweight prompt-injection heuristics** before and after the model call.

Operators use the **Caju AI dashboard** (served at `/`) to monitor scans, entity counts, latency, recent audit events (no raw PII), switch YAML profiles (`lgpd` / `gdpr` / `strict`), and toggle runtime feature flags persisted in `config/features.json`.

```mermaid
flowchart LR
  Ops([Ops / Caju AI Dashboard])
  Client([Client / App])
  LiteLLM[LiteLLM Proxy]
  Guard[Guardrails Sidecar]
  Flags[(Feature flags JSON)]
  PresidioA[Presidio Analyzer]
  PresidioN[Presidio Anonymizer]
  LLM[(LLM Provider or Mock)]

  Ops -->|toggle features / profile| Guard
  Guard --> Flags
  Client -->|POST /v1/chat/completions| LiteLLM
  LiteLLM -->|pre_call: generic_guardrail_api| Guard
  Guard --> PresidioA
  PresidioA --> Guard
  Guard --> PresidioN
  PresidioN --> Guard
  Guard -->|NONE / MASK / BLOCK| LiteLLM
  LiteLLM -->|forward sanitized prompt| LLM
  LLM --> LiteLLM
  LiteLLM -->|post_call| Guard
  Guard --> LiteLLM
  LiteLLM --> Client
```

## Policy-as-config

Profiles live in `config/profiles/*.yaml`:

| Profile | Intent |
|---------|--------|
| `lgpd` | Mask Brazilian identifiers + email; block credit cards |
| `gdpr` | Mask EU-relevant entities (IBAN, NRP, email) |
| `strict` | Block most detected entities (high-friction environments) |

Per-entity actions:

- `allow` — detect-only / no transform
- `mask` — replace with typed placeholder (`<BR_CPF>`)
- `pseudonymize-reversible` — Presidio encrypt operator (key from env)
- `block` — return `BLOCKED` to LiteLLM

Runtime profile selection: `additional_provider_specific_params.profile` from LiteLLM config or per-request metadata.

## Audit & observability

- **Audit events:** JSON lines via logger `guardrails.audit` — entity **counts**, rule names, latency, trace IDs — **no raw PII text**.
- **Metrics:** Prometheus on `/metrics` (`guardrails_requests_total`, `guardrails_scan_latency_seconds`).
- **Health:** `/health` for orchestration probes.

OpenTelemetry export is a thin adapter on the audit JSON (MVP backlog).

## Prompt injection (PoC)

Regex/heuristic bundle in `guardrails/injection.py`:

- Instruction override ("ignore previous instructions")
- Role hijack ("you are now")
- Exfiltration ("reveal system prompt")
- Delimiter attacks (fake system blocks)

Controlled by `injection.enabled` and `injection.block_on_match` per profile.

## LiteLLM configuration

`config/litellm.yaml`:

- `guardrail: generic_guardrail_api`
- `api_base: http://guardrails-router:8765`
- `mode: [pre_call, post_call]`
- Mock model via `mock_response` (no external API keys)

## Deployment topologies

### Docker Compose (v6)

| Service | Role |
|---------|------|
| `api` | Unified pipeline FastAPI (`caju-guardrails-api:v6`, `:8765` localhost) |
| `web` | React UI via nginx (`caju-guardrails-web:v6`, host `:8088` → `:8080`) |
| `presidio-*` | Optional remote Presidio (`--profile presidio`) |

In-process Presidio + spaCy is the default; no router/workers split.

### Kubernetes (target)

- Sidecar container in LiteLLM pod **or** standalone Deployment + Service.
- NetworkPolicy: only LiteLLM may reach guardrails port.
- HPA on CPU/latency from Prometheus.

## Security notes

- `GUARDRAILS_ENCRYPT_KEY` must come from a secret manager in production.
- Run sidecar as non-root; read-only root filesystem where possible.
- Pin Presidio/spaCy versions; scan images in CI.

---

## MVP backlog (prioritized)

### P0 — Required for credible MVP

1. **Brazilian recognizer pack:** RG, CNH, PIS/PASEP, título de eleitor, CEP with tests.
2. **GDPR special-category lexicons** (health, religion, ethnicity, sexual orientation) as configurable word-lists + false-positive review workflow.
3. **EU national ID recognizers** (per-country regex + checksum where defined).
4. **Streaming `post_call` strategy** — document audit-only vs incremental redaction with LiteLLM streaming hooks.
5. **OpenTelemetry exporter** for audit + usage events (OTLP gRPC/HTTP).
6. **Policy hot-reload** without process restart (watch YAML + safe swap).
7. **Integration test suite** — compose harness asserting masked prompts never reach mock provider logging.
### P1 — Production hardening

8. Dual-language NLP pipeline tuning (pt-BR + en) with recognizer allow-lists.
9. Rate limiting and request size caps on sidecar.
10. Key rotation for reversible pseudonymization + deanonymize API for authorized flows.
11. Helm chart (Deployment, Service, ServiceMonitor, PodSecurity).
12. Signed container images and SBOM in CI.

### P2 — Advanced

13. Optional transformer NER on GPU for ambiguous `PERSON` in Portuguese.
14. Cross-field correlation (CPF + name in same message boosts scores).
15. Admin UI for profile editing and shadow-mode evaluation.
16. Federated policy bundles (OPA/Rego export).

---

## Repository layout

```
config/                 # litellm, profiles, features, owasp_coverage
guardrails/
  app.py                # FastAPI API (no static dashboard)
  pipeline/             # normalization + detectors
  engine.py / features.py / catalog.py / …
frontend/               # Caju AI ops UI (nginx container)
tests/
scripts/                # owasp_coverage, etc.
docs/
docker-compose.yml
Dockerfile              # api multi-stage
frontend/Dockerfile     # web multi-stage
```
