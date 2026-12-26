# Sub-agent connectors + Microsoft Presidio validation

## Key finding about "anomaly" in Presidio

**Presidio does not implement behavioral anomaly detection.**
It is an SDK/service for **PII identification and anonymization** (text/image/structured data): recognizers (regex, checksum, spaCy/transformers NER), context enhancement, and anonymizer operators ([Presidio FAQ](https://github.com/microsoft/presidio/blob/main/docs/faq.md), [Analyzer](https://github.com/microsoft/presidio/blob/main/docs/analyzer/index.md)).

Concepts sometimes confused with "anomaly":

| Presidio concept | What it really is |
|------------------|-------------------|
| `score_threshold` | Recognizer confidence filter (reduces false positives) |
| Context Aware Enhancer | Score boost when context words are present ("CPF", "email") |
| False positives / FN | PII detection trade-off, not a behavioral baseline |

**Usage** anomalies (request bursts, length deviation, access patterns) are covered by the `anomaly` detector of the v6 pipeline — Presidio is only the PII layer.

## How Presidio works (validated in code)

### Analyzer (detection)

1. `RecognizerRegistry` loads predefined + custom recognizers.
2. `AnalyzerEngine.analyze(text, language, …)` runs NLP + recognizers.
3. Returns a list of `RecognizerResult` (`entity_type`, `start`, `end`, `score`).
4. REST: `POST /analyze` with `text`, `language`, `score_threshold`, `entities`, `ad_hoc_recognizers`, `context`, `allow_list`.

### Anonymizer (action)

- Operators: `replace`, `mask`, `redact`, `hash`, `encrypt` (+ decrypt).
- REST: `POST /anonymize` with text + analyzer results + operator config.

### Extension

- Custom `PatternRecognizer` / `EntityRecognizer`.
- NLP engines: spaCy, Stanza, Transformers.
- Country filter + YAML registry.

## v6 pipeline (Presidio)

In v6, PII runs in-process in `guardrails/pipeline/pii.py` (Presidio + spaCy `pt`/`en`). The optional HTTP connector in `guardrails/connectors/presidio.py` remains available for `--profile presidio`.

| Component | Type | Role |
|-----------|------|------|
| `presidio` / PII pipeline | in_process **or** HTTP sidecar | PII detect + mask/block |
| `anomaly` | in_process | Prompt/usage anomaly (baseline + heuristics) |

## Presidio connector modes

1. **`in_process`** (PoC default) — `AnalyzerEngine` + `AnonymizerEngine` in the same process as the sidecar.
2. **`http`** — calls `PRESIDIO_ANALYZER_URL` / `PRESIDIO_ANONYMIZER_URL` (official Presidio Docker images), useful when heavy NLP runs in another container.

## Anomaly connector (what Presidio does not cover)

PoC signals:

- Prompt length deviation versus the tenant average (z-score)
- Request bursts (rate above the baseline)
- High density of digits / emails (leak proxy)
- Injection signals (shares heuristics, but produces a separate verdict)

Actions: `NONE` | `BLOCKED` (if score ≥ threshold and the feature is enabled).

## Diagram

```mermaid
flowchart LR
  Eng[GuardrailsEngine]
  PII[pipeline PII / Presidio]
  Ano[anomaly]
  Inj[prompt_injection]
  Sec[secrets]

  Eng --> PII
  Eng --> Ano
  Eng --> Inj
  Eng --> Sec
  PII -->|analyze+anonymize| PA[(Presidio lib or HTTP)]
  Ano -->|baseline stats| Mem[(in-memory tenant stats)]
```
