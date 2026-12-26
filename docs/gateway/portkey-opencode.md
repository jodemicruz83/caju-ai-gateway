# Portkey Gateway + OpenCode with Caju Guardrails

This guide wires [Portkey Gateway](https://portkey.ai/docs) (`portkeyai/gateway:1.15.2`) in front of your LLM provider and delegates input/output policy to Caju via `POST /v1/portkey/webhook`.

## How the hook works

1. Portkey runs **before-request** and **after-request** hooks from the `default.webhook` guardrail plugin.
2. Each hook `POST`s JSON to Caju:

   | Field | Meaning |
   | --- | --- |
   | `eventType` | `beforeRequestHook` (input) or `afterRequestHook` (output) |
   | `request.json` / `response.json` | OpenAI-compatible bodies (`messages[]` or `choices[].message.content`) |
   | `request.text` / `response.text` | Plain-text fallback when JSON fields are empty |

3. Caju runs the same pipeline as `/v1/guardrail`: **local `caju_*` detectors → baseline PT-BR/LGPD profile → configured external engines** (AWS Bedrock guardrails, NVIDIA NeMo Guardrails, Guardrails AI), in that order.
4. Caju responds with HTTP 200 and Portkey’s verdict shape:

   - `{"verdict": true, "data": {"action": "NONE"}}` — allow
   - `{"verdict": false, "data": {"action": "BLOCKED", ...}}` — block (Portkey returns HTTP **446** to the client when `deny: true`)
   - `{"verdict": true, "transformedData": {"request": {"json": ...}}}` or `{"response": {"json": ...}}` — masked PII/content (`GUARDRAIL_INTERVENED`)

Authenticate the webhook with the same tenant keys as `/v1/guardrail`: `X-Api-Key` or `Authorization: Bearer` using a **`tenant_app`** or **`tenant_admin`** key. **`platform_admin`** keys receive 403.

## Portkey guardrail config (snippet)

Use `strict_open_ai_compliance: true` and point both hooks at Caju:

```json
{
  "before_request_hooks": [
    {
      "type": "guardrail",
      "id": "caju-input",
      "deny": true,
      "checks": [
        {
          "id": "default.webhook",
          "parameters": {
            "webhookURL": "http://caju-guardrails-web:8080/v1/portkey/webhook",
            "headers": {
              "X-Api-Key": "${CAJU_TENANT_APP_KEY}"
            },
            "timeout": 5000,
            "failOnError": false
          }
        }
      ]
    }
  ],
  "after_request_hooks": [
    {
      "type": "guardrail",
      "id": "caju-output",
      "deny": true,
      "checks": [
        {
          "id": "default.webhook",
          "parameters": {
            "webhookURL": "http://caju-guardrails-web:8080/v1/portkey/webhook",
            "headers": {
              "X-Api-Key": "${CAJU_TENANT_APP_KEY}"
            },
            "timeout": 5000,
            "failOnError": false
          }
        }
      ]
    }
  ],
  "strict_open_ai_compliance": true
}
```

From the optional Compose file [`docker-compose.portkey.example.yml`](./docker-compose.portkey.example.yml), Portkey joins the `caju-guardrails_default` network. The webhook URL uses the `web` container (`caju-guardrails-web:8080`), which proxies `/v1/*` to the API service.

## Supported Portkey upstream providers

The Gateway management UI and `PUT /api/gateway/config` accept these upstream provider ids (stored per tenant and reflected in generated `portkey_config` / OpenCode snippets):

| Provider id | API key env var (on the gateway host) | Notes |
| --- | --- | --- |
| `bedrock` | (IAM / AWS credential chain) | Set `aws_region` in config; default model e.g. `meta.llama3-1-8b-instruct-v1:0` |
| `openai` | `OPENAI_API_KEY` | |
| `anthropic` | `ANTHROPIC_API_KEY` | |
| `openrouter` | `OPENROUTER_API_KEY` | No AWS region |
| `groq` | `GROQ_API_KEY` | Default model `openai/gpt-oss-120b`; models such as `openai/gpt-oss-20b`, `qwen/qwen3.8-27b` |
| `openai_compatible` | your choice | Requires `upstream_base_url` (http/https) |

Generated `portkey_config` includes `provider`, `provider_key_env` (when applicable), `default_model`, and `suggested_models` alongside the Caju webhook guardrail hooks. Set `GROQ_API_KEY` (or the matching env name) only on the Portkey container — never in the Caju UI or SQLite config.

## OpenCode custom provider

Point OpenCode at Portkey’s OpenAI-compatible endpoint:

```json
{
  "provider": {
    "type": "openai",
    "options": {
      "baseURL": "https://llm-gateway.example.com/v1",
      "apiKey": "<YOUR_LLM_PROVIDER_KEY>"
    }
  }
}
```

**Recommended (Caju key server-side):** terminate TLS on Traefik and inject headers so clients never hold the Caju `tenant_app` key:

- `x-portkey-provider` — e.g. `openai`, `groq`, `openrouter`
- `x-portkey-config` — JSON Portkey virtual key / config id
- `X-Api-Key` — Caju tenant key (for hooks only if you route hook traffic separately; hook headers are configured in Portkey’s guardrail JSON as above)

Do **not** put HTTP basic auth on the Portkey route: `Authorization` must remain the upstream LLM provider API key.

**Alternative:** set `X-Api-Key` directly in Portkey’s webhook `headers` block (as in the snippet); OpenCode only needs the Portkey URL and the LLM provider key.

## Streaming note

When the client sends `"stream": true`, Portkey **does not** run after-request hooks on individual SSE chunks. **Before-request hooks always run.** Plan output scanning accordingly (disable streaming for sensitive flows, or accept that streamed token output is not rewritten by Caju’s after hook).

## Deploy checklist

1. Start Caju Guardrails API + issue a `tenant_app` API key.
2. Configure Bedrock / NeMo / Guardrails AI engines in the Caju UI or API if you use them (they run automatically after local + baseline stages).
3. Start `portkeyai/gateway:1.15.2` with hook URLs and `strict_open_ai_compliance: true`.
4. Point OpenCode (or any OpenAI-compatible client) at Portkey `:8787` / your Traefik hostname.
5. Verify: prompt with test PII → masked in `transformedData`; prompt injection → HTTP 446 from Portkey.

See also: [`docker-compose.portkey.example.yml`](./docker-compose.portkey.example.yml).