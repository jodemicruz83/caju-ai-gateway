# Investigation: Presidio, LiteLLM, and `llm-guardrails-lite`

## Executive summary

Microsoft **Presidio** (MIT) provides a mature **analyzer + anonymizer** split, pluggable recognizers, YAML configuration, and production-oriented Docker images. It is a strong foundation for **LGPD/GDPR-style PII controls** on LLM traffic, but it does **not** ship first-class Brazil-specific identifiers, GDPR **special-category** semantics, or prompt-injection policies out of the box.

**Recommendation:** **build on top of Presidio** (library dependency + custom recognizers + policy layer), exposed as a **dedicated guardrails sidecar** integrated with LiteLLM via **`generic_guardrail_api`** (`pre_call` + `post_call`). Avoid forking Presidio unless we need invasive core changes.

---

## 1. Presidio architecture (scratch clone analysis)

### Components

| Component | Role |
|-----------|------|
| **presidio-analyzer** | Detects PII via recognizers (regex, NLP, checksums, context boosting). |
| **presidio-anonymizer** | Applies operators: replace, mask, redact, hash, encrypt/decrypt (reversible pseudonymization). |
| **presidio-analyzer HTTP** | Flask REST (`/analyze`, `/health`, batch APIs) on port 3000 by default. |
| **presidio-anonymizer HTTP** | Companion service for `/anonymize` and deanonymization flows. |
| **presidio-image-redactor / structured / CLI** | Out of scope for this PoC (non-text modalities). |

### Analyzer internals

- **RecognizerRegistry** loads predefined + custom recognizers; supports **`countries`** filter (e.g. `us`, `uk`) while keeping locale-agnostic recognizers (email, credit card, IBAN, URL, etc.).
- **NLP engines:** spaCy (default), Stanza, Transformers; optional LangExtract for LLM-based entity detection.
- **Context enhancement** raises scores when entity-like tokens appear near keywords (e.g. "CPF", "cadastro").
- **Score thresholds** filter low-confidence hits before anonymization (LiteLLM's built-in Presidio hook exposes `presidio_score_thresholds` similarly).

### Anonymizer operators

- **replace** — placeholder tokens (`<ENTITY>`), default for masking in LLM prompts.
- **mask / redact / hash** — irreversible presentation or removal.
- **encrypt + decrypt** — reversible pseudonymization when a stable key is available (important for `post_call` unmask flows in some designs).

### REST & Docker

- Separate container images per service (`presidio-analyzer`, `presidio-anonymizer`), plus GPU/transformer variants.
- Configuration via env vars (`ANALYZER_CONF_FILE`, `NLP_CONF_FILE`, `RECOGNIZER_REGISTRY_CONF_FILE`).

### Custom recognizers

Presidio documents Brazilian CPF as a **PatternRecognizer** example (`COUNTRY_CODE = "br"`, `supported_language = "pt"`), but **no built-in `br` country pack** exists in the predefined registry—teams add CPF/CNPJ themselves.

### Portuguese (pt-BR)

- spaCy model **`pt_core_news_sm`** (or larger) is the typical NLP backend for Portuguese NER (`PERSON`, etc.).
- Regex recognizers work without strong NER but still benefit from language-tagged registry entries.
- **Gap:** RG, CNH, PIS, título de eleitor, CEP formats, and Brazilian phone variants are not predefined.

### Performance & latency (order-of-magnitude)

| Stage | Typical range (PoC) | Notes |
|-------|---------------------|-------|
| Regex-only entities | 1–15 ms / KB | CPF/CNPJ with checksum validation |
| spaCy `sm` models | 20–80 ms / short prompt | Dominated by model load (amortized) + tokenization |
| Transformers NER | 100 ms–seconds | Not recommended on hot path without GPU |
| HTTP sidecar hop | +1–5 ms | Same pod / docker network |

For LiteLLM `pre_call`, guardrail latency **adds to time-to-first-token** unless using `during_call` (parallel, blocking-only for masking) or `logging_only` (audit-only).

### License

Presidio is **MIT**. Compatible with our **Apache-2.0** distribution if we attribute correctly and document Presidio as a dependency.

---

## 2. LiteLLM guardrails integration

### Built-in Presidio guardrail

- Config key `guardrail: presidio` with `mode`: `pre_call`, `post_call`, `during_call`, `logging_only`.
- Supports `pii_entities_config` (MASK/BLOCK per entity), `presidio_language`, `presidio_score_thresholds`.
- Runs **inside** the proxy process or against Presidio sidecar URLs (deployment-dependent).
- **Limitation for our product:** no LGPD profiles, no Brazil-specific entities, no unified audit envelope.

### Generic Guardrail API (recommended for sidecar)

- `guardrail: generic_guardrail_api` with `api_base: http://guardrails:8765` (no path suffix).
- LiteLLM POSTs to `{api_base}/beta/litellm_basic_guardrail_api`.
- Request includes `texts`, `input_type` (`request` | `response`), metadata, `additional_provider_specific_params`.
- Response contract:
  - `action`: `NONE` | `BLOCKED` | `GUARDRAIL_INTERVENED`
  - `blocked_reason` when blocked
  - `texts` when masking/rewriting

### CustomGuardrail (in-process)

- Python class implementing `apply_guardrail` mounted into the LiteLLM container.
- Lower operational complexity but **ties releases** to proxy image and prevents independent scaling of detection logic.

### Sidecar wiring

**Docker Compose:** two services on a shared network; LiteLLM reaches `http://guardrails:8765`.

**Kubernetes:** add a second container in the LiteLLM pod:

```yaml
containers:
  - name: litellm-proxy
    image: litellm-proxy:tag
  - name: guardrails
    image: llm-guardrails-lite:tag
    ports: [{ containerPort: 8765 }]
```

Use `localhost` only when sharing the network namespace (same pod).

---

## 3. LGPD / GDPR gap analysis

### Brazil (LGPD)

| Identifier / data | Presidio OOTB | Needed for compliance-oriented MVP |
|-------------------|---------------|-------------------------------------|
| CPF | Example only | ✅ Custom recognizer + checksum (PoC) |
| CNPJ | No | ✅ Custom recognizer + checksum (PoC) |
| RG, CNH, PIS, título de eleitor | No | Recognizers + optional gov checksum rules |
| CEP | No | Pattern + validation against format |
| Brazilian phone | Generic `PHONE_NUMBER` partial | ✅ BR-specific patterns + DDD rules |
| Sensitive personal data (Art. 5 II) | No typed entities | Classifiers / lexicons (health, biometrics, union, etc.) |

### EU (GDPR)

| Identifier / data | Presidio OOTB | Gap |
|-------------------|---------------|-----|
| IBAN | Yes (agnostic) | Tune thresholds per country |
| National IDs | Country packs (DE, ES, UK, …) | Per-member-state coverage incomplete |
| Special-category (Art. 9) | Limited | Needs domain models or LLM adjudication with strict logging rules |

### Prompt injection / anomaly

- Presidio is **not** a prompt firewall.
- LiteLLM supports other vendors (Lakera, Bedrock, etc.) but we need **deterministic heuristics + optional ML** in our sidecar for air-gapped deployments.

---

## 4. Build vs wrap vs fork

| Approach | Pros | Cons |
|----------|------|------|
| **Wrap Presidio services** | Fastest; reuse REST images | Two hops (analyze + anonymize); harder policy composition |
| **Build on Presidio libraries** ✅ | Single FastAPI service; YAML policies; custom recognizers | We own scaling, model updates, security patches |
| **Fork Presidio** | Full control | High maintenance; upstream drift |

**Chosen for PoC:** library-based **FastAPI sidecar** with Presidio analyzer + anonymizer, YAML profiles (`lgpd`, `gdpr`, `strict`).

---

## 5. Recommended LiteLLM integration mode

| Mode | Use |
|------|-----|
| **`pre_call`** | Mask or block PII **before** provider call (default for LGPD minimization). |
| **`post_call`** | Scan/redact model output; required for leakage from memorization or tool loops. |
| **`during_call`** | Optional latency win for **block-only** checks (masking may not apply in time). |
| **`logging_only`** | Compliance telemetry without blocking (background worker). |

PoC uses **`generic_guardrail_api`** with **`pre_call` + `post_call`** and `default_on: true`.

---

## 6. Risk & latency analysis

| Risk | Mitigation |
|------|------------|
| False negatives on pt-BR IDs | Checksum validators + context keywords + tests |
| False positives on numbers | Score thresholds; country filters; allow-lists |
| Guardrail bypass via encoding | Normalize Unicode; optional second-pass decoding |
| Sidecar unavailable | LiteLLM `fail_closed` default on generic API; document `fail_open` for dev only |
| PII in audit logs | Entity **counts** only; no raw spans in JSON audit events |
| Latency SLO breach | Regex-first path; `sm` spaCy models; horizontal pod autoscaling on sidecar |

**Latency budget (target MVP):** p95 `< 150 ms` for `< 4 KB` prompts with `sm` models on 2 vCPU; measure with Prometheus histogram on `/metrics`.

---

## 7. PoC deliverables in this repo

- FastAPI guardrails implementing LiteLLM generic API contract
- Custom **CPF**, **CNPJ**, **BR phone** recognizers with checksum / DDD validation
- YAML profiles for **lgpd**, **gdpr**, **strict**
- `docker-compose.yml` — LiteLLM + guardrails sidecar + mock LLM
- Unit tests for validators; demo script for masking