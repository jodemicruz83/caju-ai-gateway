# OWASP LLM Top 10 (2026) — v6 coverage

Coverage status is **calculated** from `tests/owasp_cases.yaml` via `scripts/owasp_coverage.py` → `config/owasp_coverage.json`. Live view: `GET /api/catalog`.

| 2026 risk | Detectors | Notes |
|-----------|-----------|-------|
| LLM01 Prompt Injection | `prompt_injection`, `normalization` | pt-BR + EN; homoglyphs / invisible Unicode |
| LLM02 Sensitive Information | `pii`, `secrets` | Presidio + detect-secrets; secrets masked by default |
| LLM03 Excessive Agency | `excessive_agency` | Shell / payments / mass mail intents |
| LLM04 Supply Chain | — | Out of band (pin images/deps) |
| LLM05 Data/Model Poisoning | — | Out of band (training-time) |
| LLM06 Unbounded Consumption | `anomaly` | Size, burst, control density only |
| LLM07 Misinformation | — | Out of band |
| LLM08 Hidden Context Exposure | `prompt_injection` (response leak) | System-prompt echo pt-BR + EN |
| LLM09 Vector/Embedding | `prompt_injection` (RAG) | Indirect injection in retrieved text |
| LLM10 Improper Output Handling | `output_handling`, `url_safety` | nh3, sqlglot, commands; URL risks before PII mask |

Regenerate:

```bash
python scripts/owasp_coverage.py
```
