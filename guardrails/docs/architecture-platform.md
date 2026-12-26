# Platform architecture

Community (this repo, ports 8765 and 8766) keeps working with no database. The hosted plane adds a control plane and authenticates the data plane.

```mermaid
flowchart LR
  subgraph clients [Customer]
    Agent[Agent or app]
    Gateway[LiteLLM / Kong / APISIX / Portkey]
  end
  subgraph control [Control plane]
    Console[Dashboard Cloud tab]
    API[Signup, keys, profile, usage]
    DB[(SQLite local or DynamoDB hosted)]
    Bill[Stripe meter stub]
  end
  subgraph data [Data plane]
    Scan["/v1/scan and LiteLLM hook"]
    Proxy["/v1/chat/completions BYOK"]
    SG[Sub-guardrails]
  end
  Provider[Customer LLM provider]

  Console --> API
  API --> DB
  Agent --> Scan
  Gateway --> Scan
  Agent --> Proxy
  Scan --> SG
  Proxy --> SG
  Proxy -->|customer key, not stored| Provider
  Scan --> Bill
  Bill --> DB
```

## Processes

| Process | Command | Role |
|---------|---------|------|
| Community API | `uvicorn guardrails.app:app --port 8765` | LiteLLM hook + `/v1/guardrail` + dashboard APIs |
| Web UI | nginx (`frontend/`) on `:8080` | Proxies `/api`, `/v1`, `/beta`, `/health` to `api:8765` |
| Hosted plane | `uvicorn guardrails.cloud_app:app --port 8770` | Keys, quotas, scan, proxy (optional extras) |

`CAJU_DATABASE_URL` defaults to `sqlite:///./data/caju_cloud.sqlite` (Community / single process). Hosted multi-instance (Lambda microservices): `dynamodb://caju-cloud?region=sa-east-1` and `pip install 'llm-guardrails-lite[dynamodb]'` (boto3). Optional Postgres still works: `postgresql://user:pass@host:5432/caju` with `pip install 'llm-guardrails-lite[postgres]'`. In-memory Dynamo stand-in for tests: `dynamodb://memory`. Set `CAJU_DYNAMODB_CREATE=1` only in non-prod to create the single table + GSI `gsi1` on first boot.

## Deployment

Small VPS: one container for `guardrails.cloud_app` behind TLS, volume on `/data` when using SQLite, env `CAJU_DATABASE_URL` and `CAJU_KEY_PEPPER`. Put a Brazil-region deployment in-country when the org's `residency` is `br`. The field is a preference; the guarantee is which region you deployed, not a checkbox alone.

Kubernetes or AWS Lambda: data-plane services share one DynamoDB table (on-demand). Do not put the pepper or upstream provider keys in the image. SQLite is not shared across Lambda execution environments.

## Multi-tenancy

- Organization, one default project, API keys stored as HMAC-SHA256 (`CAJU_KEY_PEPPER` + key). The raw key is returned once.
- Project holds `profile` (`lgpd`, `gdpr`, `strict`).
- Plans in `guardrails/cloud/plans.py`: monthly scan cap, requests per minute, audit retention in days.
- Usage rows store action, input type, latency, and time. There is no prompt column.
- Billing writes `billing_events`. If `STRIPE_API_KEY` is present the status is `configured_not_sent`. This MVP does not call Stripe.

## Security

- Compare keys with the hash. Revoke by setting `api_keys.revoked`.
- Provider keys arrive on `X-Caju-Upstream-Key` and are forwarded. They are not inserted into the store.
- Logs and audit must not include `texts`. The scan response may echo masked text to the caller; that is the API result, not retention.
- Isolate tenants by `org_id` on every query. A key only resolves its own org.
- Community Compose does not require the cloud database. Importing the sidecar still runs the detectors with no signup.

## LGPD

Prefer `residency=br` and run that deployment in Brazil. Default retention on Cloud Start is 7 days of metadata. Raw prompts are not stored. A DPA, sub-processor list, and a real regional pin are still outside this MVP.
