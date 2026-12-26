# Point an agent or gateway at Caju AI Guardrails

Hosted base URL in examples: `https://guardrails.example.com`. Self-host Community API: `http://127.0.0.1:8765` (or UI proxy `http://localhost:8088`). Optional cloud plane: `uvicorn guardrails.cloud_app:app --port 8770`.

Cloud keys: `POST /v1/orgs` on `cloud_app` (returned once). Community Compose does not require a key for `/v1/guardrail`.

## LiteLLM `generic_guardrail_api`

On the hosted app the hook requires the org key. The Community API on port 8765 still exposes the same path **without** a key, for local Compose.

```yaml
guardrails:
  - guardrail_name: caju
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: https://guardrails.example.com
      api_key: caju_live_replace_me
      default_on: true
      additional_provider_specific_params:
        profile: lgpd
```

`api_base` is the origin. LiteLLM calls `POST /beta/litellm_basic_guardrail_api`.

## OpenAI-compatible proxy (BYOK)

The customer changes `base_url`. Their provider key travels in a header and is not stored.

```python
from openai import OpenAI

client = OpenAI(
    base_url="https://guardrails.example.com/v1",
    api_key="caju_live_replace_me",
    default_headers={
        "X-Caju-Upstream-Base": "https://api.openai.com/v1",
        "X-Caju-Upstream-Key": "sk-their-provider-key",
    },
)
client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Olá"}],
)
```

A block returns HTTP 400 with `error.type = guardrail_blocked`. The provider is not called.

## REST scan

```bash
curl -s https://guardrails.example.com/v1/scan \
  -H "Authorization: Bearer caju_live_replace_me" \
  -H "content-type: application/json" \
  -d '{"texts":["Meu CPF é 529.982.247-25"],"input_type":"request"}'
```

`input_type` is `request` or `response`.

### Python SDK

```python
from caju_guardrails import CajuGuardrails

client = CajuGuardrails("caju_live_replace_me", "https://guardrails.example.com")
print(client.scan(["texto do usuário"]))
```

Package path: `sdk/python`. Install with `pip install -e sdk/python` only after adding a `pyproject.toml` there; until then put `sdk/python` on `PYTHONPATH`.

### TypeScript SDK

```ts
import { CajuGuardrails } from "./sdk/typescript/src/index.ts";

const client = new CajuGuardrails("caju_live_replace_me", "https://guardrails.example.com");
await client.scan(["texto do usuário"], "request");
```

## LangChain / LangGraph

```python
from langchain_core.runnables import RunnableLambda
from caju_guardrails import CajuGuardrails

caju = CajuGuardrails("caju_live_replace_me", "https://guardrails.example.com")

def guard(state):
    verdict = caju.scan([state["input"]], "request")
    if verdict["action"] == "BLOCKED":
        raise RuntimeError(verdict["blocked_reason"])
    if verdict["action"] == "GUARDRAIL_INTERVENED":
        state["input"] = verdict["texts"][0]
    return state

chain = RunnableLambda(guard)  # then pipe the model
```

LangGraph node: the same function, registered with `graph.add_node("guard", guard)` before the model node.

## OpenAI Agents SDK

```python
from agents import Agent, GuardrailFunctionOutput, input_guardrail
from caju_guardrails import CajuGuardrails

caju = CajuGuardrails("caju_live_replace_me", "https://guardrails.example.com")

@input_guardrail
def caju_input(ctx, agent, text):
    verdict = caju.scan([text], "request")
    return GuardrailFunctionOutput(
        output_info=verdict,
        tripwire_triggered=verdict["action"] == "BLOCKED",
    )
```

## Gateways

Kong (request-termination sketch). The plugin calls scan and returns 400 when `action` is `BLOCKED`:

```lua
local http = require "resty.http"
local cjson = require "cjson"
local httpc = http.new()
local res = httpc:request_uri("https://guardrails.example.com/v1/scan", {
  method = "POST",
  headers = {
    ["Authorization"] = "Bearer caju_live_replace_me",
    ["Content-Type"] = "application/json",
  },
  body = cjson.encode({ texts = { ngx.var.request_body }, input_type = "request" }),
})
```

APISIX `serverless-pre-function` can run the same HTTP call in Lua before the upstream.

Portkey custom guardrail: set a webhook check to `POST https://guardrails.example.com/v1/scan` with the org key. Portkey's own guardrail IDs are separate; this hook is the Caju verdict.

## MCP tool-call scanning

Before the agent executes a tool, scan the serialized call as a request:

```python
import json
from caju_guardrails import CajuGuardrails

caju = CajuGuardrails("caju_live_replace_me", "https://guardrails.example.com")

def before_tool(name, arguments):
    verdict = caju.scan(
        [json.dumps({"tool": name, "arguments": arguments}, ensure_ascii=False)],
        "request",
    )
    if verdict["action"] == "BLOCKED":
        raise PermissionError(verdict["blocked_reason"])
```

Scan tool results as `input_type=response` before they re-enter the model.
