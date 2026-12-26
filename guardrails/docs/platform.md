# Caju AI Guardrails — platform

Open-core product. The Community edition is this repository (Apache-2.0): a self-hosted sidecar. The paid plane is a multi-tenant API a customer points an agent or gateway at. No employer, customer, or private hostname belongs in this document.

## Editions

| Edition | Who runs it | License / contract | What it is |
|---------|-------------|--------------------|------------|
| Community | The user, any machine | Apache-2.0 | Current sidecar: unified pipeline, local UI (`frontend/`), Docker Compose. No account, no phone-home. |
| Cloud | Caju AI | Paid subscription after the free Cloud Start quota | Hosted `POST /v1/scan`, LiteLLM hook, and OpenAI-compatible proxy. Per-org keys, profiles, usage, audit metadata. |
| Enterprise | Customer cluster, with a support contract | Commercial, price on request | Same containers as Community plus SSO, a named support channel, and a residency / SLA schedule. SSO is not implemented in this MVP. |

The Brazilian recognizers (CPF, CNPJ, phone) stay in Community. Paying does not unlock the detection code. It pays for hosting, retention, quotas, and support. A "LGPD pack" as a copyrighted add-on would fight the open-core promise.

## Free vs paid

| Capability | Community | Cloud Start | Cloud Team | Enterprise |
|------------|-----------|-------------|------------|------------|
| All current sub-guardrails | Yes, local | Yes, hosted | Yes | Yes, their cluster |
| Dashboard | Local (`frontend/`) | Console (org, key, usage) | Same | Same |
| Audit | Process memory / SQLite monitoring | 7 days of metadata, no prompt text | 30 days of metadata | 365 days, contract |
| SLA / SSO | No | No | Email support, no SLA | Contract SLA, SSO planned |
| Data residency | Wherever they deploy | Preference `br`, `eu`, or `us` | Same | Dedicated region |

Cloud prices below are **proposals for this product**, not copies of another vendor's invoice.

| Proposal | Included | Price |
|----------|----------|-------|
| Community self-host | Unlimited local scans | US$ 0 |
| Cloud Start | 10,000 scans / month, 30 requests / minute | US$ 0 |
| Cloud Team | 100,000 scans / month, then metered | US$ 49 / month proposed. Overage not published until Stripe is live. |
| Enterprise | Quota in contract, SSO, SLA | Talk to us |

Meter (when billing is real): one scan = one `POST /v1/scan` or one LiteLLM guardrail call. The OpenAI proxy meters the pre-call and, when the upstream answers, the post-call. Stripe is stubbed: events land in `billing_events` and are not sent.

## Public prices we compared (do not treat these as our prices)

- [Lakera Guard pricing](https://platform.lakera.ai/pricing): Community is US$ 0 / month, 10,000 requests / month, prompts up to 8,000 tokens, SaaS, EU residency. Enterprise is "Let's chat" (flexible volume, SaaS or self-hosted, SSO, RBAC, SIEM, EU/US). No public overage rate.
- [Portkey pricing](https://portkey.ai/pricing): Developer is free, 10,000 recorded logs / month, 3-day log retention. Production is US$ 49 / month, 100,000 recorded logs, then US$ 9 per extra 100,000 requests up to 3 million, 30-day log retention. Enterprise is custom. Those meters are gateway logs, not a pure guardrail SKU.
- [Portkey guardrails](https://portkey.ai/docs/product/guardrails): Developer gets BASIC guardrails; Production adds PARTNER and PRO; Enterprise adds custom guardrails. No separate per-scan price on that page.
- [Prompt Security on AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-lzvx5ody7qffw) (sold by SentinelOne): six 12-month dimensions (employees, code assistants, homegrown apps, and the self-hosted variants) are listed at US$ 10,000 each, and the listing says to contact SentinelOne for custom pricing and private offers. Treat US$ 10,000 as the published marketplace line, not a per-request rate.
- [Prisma AIRS token licensing](https://docs.paloaltonetworks.com/prisma-airs/activation-and-onboarding/token-based-licensing) (Protect AI's runtime now sits here): usage is counted per billion tokens per month. That page does not publish a dollar rate. There is no public per-scan price to cite.

## Community strategy

- Code and issues on the public Git repository. Contributions enter as connectors (`config/connectors.yaml`) or recognizers under `guardrails/recognizers/`.
- Docs in `docs/`. This file is the product brief; `docs/integrations.md` is how to point traffic here.
- A recognizer / sub-guardrail marketplace is a directory of YAML entries, not a paid store. Community can publish a folder; Cloud can enable an entry per project later.
- Discord: not opened yet. Do not print a fake invite.
- Releases stay Apache-2.0. Cloud-only code in this repo is the control plane (`guardrails/cloud/`). The detectors stay importable without it.
