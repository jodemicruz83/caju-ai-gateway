import { useMemo, useRef, useState } from "react";
import { useTenantScope } from "./tenantScope";
import {
  createGuardrail,
  updateGuardrail,
  uploadWordsYaml,
  type Guardrail,
  type GuardrailConfig,
  type GuardrailMeta,
  type Mode,
  type PatternEntry,
  type PiiEntry,
  type RuleAction,
  type WordEntry,
} from "./api";
import { ACTION_OPTIONS, Field, Icon, Modal, ModeTag, Select, Toggle, Tooltip, type Option } from "./ui";

const STEP_LABEL: Record<string, string> = {
  basic: "Basic information",
  patterns: "Pattern detection",
  words: "Blocked words",
  entities: "PII entities",
  secrets: "Secrets",
  output: "Output validation",
  limits: "Consumption limits",
  nemo: "NeMo Guardrails",
  guardrails_ai: "Guardrails AI",
};

const MODE_OPTIONS: Option[] = [
  { value: "pre_call", label: "pre_call", hint: "before the model (input)" },
  { value: "post_call", label: "post_call", hint: "after the model (output)" },
  { value: "during_call", label: "during_call", hint: "input and output stages" },
  { value: "logging_only", label: "logging_only", hint: "logs only, no enforcement" },
];

function Steps({ steps, current }: { steps: string[]; current: number }) {
  return (
    <div className="steps" aria-label="Steps">
      {steps.map((s, i) => (
        <div key={s} style={{ display: "contents" }}>
          <div className={`step ${i === current ? "active" : i < current ? "done" : ""}`} aria-current={i === current ? "step" : undefined}>
            <span className="step-dot">{i < current ? <Icon name="check" size={14} /> : i + 1}</span>
            {STEP_LABEL[s]}
          </div>
          {i < steps.length - 1 ? <div className={`step-line ${i < current ? "done" : ""}`} /> : null}
        </div>
      ))}
    </div>
  );
}

function ActionSelect({ value, onChange }: { value: RuleAction; onChange: (a: RuleAction) => void }) {
  return <Select value={value} options={ACTION_OPTIONS} onChange={(v) => onChange(v as RuleAction)} ariaLabel="Action" />;
}

function PredefinedModal({ meta, taken, onAdd, onClose }: {
  meta: GuardrailMeta; taken: Set<string>; onAdd: (p: PatternEntry) => void; onClose: () => void;
}) {
  const [pid, setPid] = useState<string | null>(null);
  const [action, setAction] = useState<RuleAction>("BLOCK");
  const options = meta.patterns.map((p) => ({ value: p.id, label: p.label, group: p.group }));
  const spec = meta.patterns.find((p) => p.id === pid);
  const dup = pid ? taken.has(pid) : false;
  return (
    <Modal top size="sm" title="Add predefined pattern" onClose={onClose}
      footer={<>
        <span />
        <div className="right">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn-primary" disabled={!spec || dup}
            onClick={() => spec && onAdd({ kind: "predefined", pattern_id: spec.id, name: spec.label, regex: spec.regex, action })}>
            Add
          </button>
        </div>
      </>}>
      <div className="modal-body">
        <Field label="Pattern type" required>
          <Select searchable value={pid} options={options} onChange={setPid} placeholder="Search or select a type" ariaLabel="Pattern type" />
        </Field>
        {spec ? (
          <div className="callout" style={{ marginBottom: 16 }}>
            {spec.description}
            <div className="mono" style={{ marginTop: 6, wordBreak: "break-all" }}>{spec.regex}</div>
            {spec.example ? <div className="hint" style={{ marginTop: 6 }}>Example: <span className="mono">{spec.example}</span></div> : null}
          </div>
        ) : null}
        {dup ? <p className="error-text">This pattern was already added.</p> : null}
        <Field label="Action" required><ActionSelect value={action} onChange={setAction} /></Field>
      </div>
    </Modal>
  );
}

function CustomRegexModal({ onAdd, onClose }: { onAdd: (p: PatternEntry) => void; onClose: () => void }) {
  const [name, setName] = useState("");
  const [regex, setRegex] = useState("");
  const [action, setAction] = useState<RuleAction>("BLOCK");
  return (
    <Modal top size="sm" title="Add custom regex" onClose={onClose}
      footer={<>
        <span />
        <div className="right">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn-primary" disabled={!name.trim() || !regex.trim()}
            onClick={() => onAdd({ kind: "custom", name: name.trim(), regex, action })}>Add</button>
        </div>
      </>}>
      <div className="modal-body">
        <Field label="Pattern name" required>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Project code" />
        </Field>
        <Field label="Regex" required hint="Python (re) syntax. Final validation runs on save.">
          <input className="input mono" value={regex} onChange={(e) => setRegex(e.target.value)} placeholder="PROJ-\\d{4}" />
        </Field>
        <Field label="Action" required><ActionSelect value={action} onChange={setAction} /></Field>
      </div>
    </Modal>
  );
}

function WordModal({ onAdd, onClose }: { onAdd: (w: WordEntry) => void; onClose: () => void }) {
  const [word, setWord] = useState("");
  const [action, setAction] = useState<RuleAction>("BLOCK");
  const [description, setDescription] = useState("");
  return (
    <Modal top size="sm" title="Add blocked word" onClose={onClose}
      footer={<>
        <span />
        <div className="right">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn-primary" disabled={!word.trim()}
            onClick={() => onAdd({ word: word.trim(), action, description: description.trim() || null })}>Add</button>
        </div>
      </>}>
      <div className="modal-body">
        <Field label="Word" required hint="Case-insensitive; matches whole words only.">
          <input autoFocus className="input" value={word} onChange={(e) => setWord(e.target.value)} placeholder="e.g. confidential" />
        </Field>
        <Field label="Action" required><ActionSelect value={action} onChange={setAction} /></Field>
        <Field label="Description (optional)">
          <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Why this word is blocked" />
        </Field>
      </div>
    </Modal>
  );
}

function PatternsStep({ meta, patterns, setPatterns }: {
  meta: GuardrailMeta; patterns: PatternEntry[]; setPatterns: (p: PatternEntry[]) => void;
}) {
  const [sub, setSub] = useState<"pre" | "custom" | null>(null);
  const group = (p: PatternEntry) =>
    p.kind === "predefined" ? meta.patterns.find((m) => m.id === p.pattern_id)?.group ?? "Predefined" : "Custom";
  return (
    <div>
      <h3 className="section-title">Pattern detection</h3>
      <p className="hint" style={{ marginBottom: 14 }}>
        Detect patterns such as CPF, email, or API keys with regex. Each pattern can block the request or mask the match.
      </p>
      <div className="row" style={{ marginBottom: 14 }}>
        <button type="button" className="btn" onClick={() => setSub("pre")}><Icon name="plus" size={15} /> Add predefined pattern</button>
        <button type="button" className="btn" onClick={() => setSub("custom")}><Icon name="plus" size={15} /> Add custom regex</button>
      </div>
      <div className="card table-wrap">
        <table className="table">
          <thead><tr><th>Type</th><th>Pattern name</th><th>Regex</th><th style={{ width: 150 }}>Action</th><th style={{ width: 60 }} /></tr></thead>
          <tbody>
            {patterns.length === 0 ? (
              <tr><td colSpan={5}><div className="empty" style={{ padding: 24 }}>No patterns added</div></td></tr>
            ) : patterns.map((p, i) => (
              <tr key={i}>
                <td><span className={`tag ${p.kind === "custom" ? "tag-blue" : "tag-primary"}`}>{group(p)}</span></td>
                <td>{p.name}</td>
                <td><span className="mono" style={{ display: "inline-block", maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }} title={p.regex}>{p.regex}</span></td>
                <td><ActionSelect value={p.action} onChange={(a) => setPatterns(patterns.map((x, j) => (j === i ? { ...x, action: a } : x)))} /></td>
                <td><button type="button" className="icon-btn danger" aria-label={`Delete ${p.name}`} onClick={() => setPatterns(patterns.filter((_, j) => j !== i))}><Icon name="trash" size={16} /></button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sub === "pre" ? (
        <PredefinedModal meta={meta} taken={new Set(patterns.map((p) => p.pattern_id ?? ""))} onClose={() => setSub(null)}
          onAdd={(p) => { setPatterns([...patterns, p]); setSub(null); }} />
      ) : null}
      {sub === "custom" ? (
        <CustomRegexModal onClose={() => setSub(null)} onAdd={(p) => { setPatterns([...patterns, p]); setSub(null); }} />
      ) : null}
    </div>
  );
}

function WordsStep({ words, setWords }: { words: WordEntry[]; setWords: (w: WordEntry[]) => void }) {
  const [adding, setAdding] = useState(false);
  const [msg, setMsg] = useState<{ kind: "info" | "error"; text: string } | null>(null);
  const file = useRef<HTMLInputElement>(null);
  async function onFile(f: File | undefined) {
    if (!f) return;
    try {
      const res = await uploadWordsYaml(await f.text());
      const known = new Set(words.map((w) => w.word.toLowerCase()));
      const fresh = res.words.filter((w) => !known.has(w.word.toLowerCase()));
      setWords([...words, ...fresh]);
      setMsg({
        kind: "info",
        text: `Imported ${fresh.length} word(s) from ${f.name}${res.count > fresh.length ? ` (${res.count - fresh.length} already existed)` : ""}.`,
      });
    } catch (e) {
      setMsg({ kind: "error", text: e instanceof Error ? e.message : String(e) });
    } finally {
      if (file.current) file.current.value = "";
    }
  }
  return (
    <div>
      <h3 className="section-title">Blocked words</h3>
      <p className="hint" style={{ marginBottom: 14 }}>
        Block or mask specific words and phrases. You can import a list from a YAML file (
        <span className="mono">blocked_words</span> with <span className="mono">keyword</span>,{" "}
        <span className="mono">action</span>, and <span className="mono">description</span>).
      </p>
      <div className="row" style={{ marginBottom: 14 }}>
        <button type="button" className="btn" onClick={() => setAdding(true)}><Icon name="plus" size={15} /> Add word</button>
        <button type="button" className="btn" onClick={() => file.current?.click()}><Icon name="upload" size={15} /> Upload YAML file</button>
        <input ref={file} type="file" accept=".yaml,.yml,text/yaml" hidden aria-label="Word list YAML file" onChange={(e) => void onFile(e.target.files?.[0])} />
      </div>
      {msg ? <div className={`alert ${msg.kind === "error" ? "alert-error" : "alert-info"}`} style={{ marginBottom: 12 }}>{msg.text}</div> : null}
      <div className="card table-wrap">
        <table className="table">
          <thead><tr><th>Word</th><th style={{ width: 150 }}>Action</th><th>Description</th><th style={{ width: 60 }} /></tr></thead>
          <tbody>
            {words.length === 0 ? (
              <tr><td colSpan={4}><div className="empty" style={{ padding: 24 }}>No words added</div></td></tr>
            ) : words.map((w, i) => (
              <tr key={i}>
                <td style={{ fontWeight: 600 }}>{w.word}</td>
                <td><ActionSelect value={w.action} onChange={(a) => setWords(words.map((x, j) => (j === i ? { ...x, action: a } : x)))} /></td>
                <td style={{ color: "var(--muted)" }}>{w.description || "—"}</td>
                <td><button type="button" className="icon-btn danger" aria-label={`Delete ${w.word}`} onClick={() => setWords(words.filter((_, j) => j !== i))}><Icon name="trash" size={16} /></button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {adding ? <WordModal onClose={() => setAdding(false)} onAdd={(w) => { setWords([...words, w]); setAdding(false); }} /> : null}
    </div>
  );
}

function EntitiesStep({ meta, picked, setPicked, threshold, setThreshold }: {
  meta: GuardrailMeta; picked: Record<string, RuleAction>; setPicked: (p: Record<string, RuleAction>) => void;
  threshold: number; setThreshold: (n: number) => void;
}) {
  return (
    <div>
      <h3 className="section-title">PII entities</h3>
      <p className="hint" style={{ marginBottom: 14 }}>Choose personal data types Presidio should find and pick an action for each.</p>
      <div className="card table-wrap" style={{ marginBottom: 16 }}>
        <table className="table">
          <thead><tr><th style={{ width: 44 }} /><th>Entity</th><th>Code</th><th style={{ width: 150 }}>Action</th></tr></thead>
          <tbody>
            {meta.pii_entities.map((e) => {
              const on = e.id in picked;
              return (
                <tr key={e.id}>
                  <td><input type="checkbox" className="check" checked={on} aria-label={e.label}
                    onChange={() => { const n = { ...picked }; if (on) delete n[e.id]; else n[e.id] = "MASK"; setPicked(n); }} /></td>
                  <td>{e.label}</td>
                  <td><span className="mono">{e.id}</span></td>
                  <td>{on ? <ActionSelect value={picked[e.id]} onChange={(a) => setPicked({ ...picked, [e.id]: a })} /> : <span className="hint">—</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Field label="Minimum confidence" tip="Detections below this score are ignored. Higher values reduce false positives." hint="Between 0.1 and 1.0. Default 0.5.">
        <input className="input" type="number" min={0.1} max={1} step={0.05} style={{ maxWidth: 140 }} value={threshold}
          onChange={(e) => setThreshold(Number(e.target.value))} />
      </Field>
    </div>
  );
}

function ChoiceCards<T extends string>({ value, onChange, options }: {
  value: T; onChange: (v: T) => void; options: { value: T; title: string; text: string }[];
}) {
  return (
    <div style={{ display: "grid", gap: 10 }}>
      {options.map((o) => (
        <button key={o.value} type="button" className={`radio-card ${value === o.value ? "sel" : ""}`} onClick={() => onChange(o.value)} aria-pressed={value === o.value}>
          <span style={{ marginTop: 2 }}>{value === o.value ? <Icon name="check" size={16} /> : <span style={{ display: "inline-block", width: 16 }} />}</span>
          <span><b>{o.title}</b><span className="hint">{o.text}</span></span>
        </button>
      ))}
    </div>
  );
}

export function GuardrailWizard({ meta, initial, onClose, onSaved, defaultProvider }: {
  meta: GuardrailMeta;
  initial: Guardrail | null;
  onClose: () => void;
  onSaved: (g: Guardrail) => void;
  defaultProvider?: string;
}) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const cfg: GuardrailConfig = initial?.config ?? {};
  const [step, setStep] = useState(0);
  const [name, setName] = useState(initial?.name ?? "");
  const [provider, setProvider] = useState<string | null>(initial?.provider ?? defaultProvider ?? null);
  const [mode, setMode] = useState<Mode>(initial?.mode ?? "pre_call");
  const [alwaysOn, setAlwaysOn] = useState(initial?.always_on ?? false);
  const [patterns, setPatterns] = useState<PatternEntry[]>(cfg.patterns ?? []);
  const [words, setWords] = useState<WordEntry[]>(cfg.words ?? []);
  const [picked, setPicked] = useState<Record<string, RuleAction>>(
    Object.fromEntries((cfg.entities ?? []).map((e: PiiEntry) => [e.entity, e.action])),
  );
  const [threshold, setThreshold] = useState(cfg.threshold ?? 0.5);
  const [secretAction, setSecretAction] = useState<RuleAction>(cfg.action ?? "MASK");
  const [htmlAction, setHtmlAction] = useState<"sanitize" | "block">(cfg.html_action ?? "sanitize");
  const [sqlAction, setSqlAction] = useState<"block" | "allow">(cfg.sql_action ?? "block");
  const [maxChars, setMaxChars] = useState<string>(cfg.max_chars != null ? String(cfg.max_chars) : initial ? "" : "24000");
  const [rpm, setRpm] = useState<string>(cfg.requests_per_minute != null ? String(cfg.requests_per_minute) : "");
  const [timeoutMs, setTimeoutMs] = useState(String(cfg.timeout_ms ?? 3000));
  const [failMode, setFailMode] = useState<"open" | "closed">(cfg.fail_mode ?? "open");
  const [nemoUrl, setNemoUrl] = useState(cfg.endpoint_url ?? "http://nemo-guardrails:8000");
  const [nemoApiMode, setNemoApiMode] = useState<"checks_api" | "openai_gateway">(
    (cfg.api_mode as "checks_api" | "openai_gateway") ?? "checks_api",
  );
  const [nemoConfigId, setNemoConfigId] = useState(cfg.config_id ?? "");
  const [nemoRails, setNemoRails] = useState((cfg.rails ?? []).join(", "));
  const [authHeaderEnv, setAuthHeaderEnv] = useState(cfg.auth_header_env ?? "");
  const [gaiUrl, setGaiUrl] = useState(cfg.endpoint_url ?? "http://guardrails-api:8000");
  const [guardName, setGuardName] = useState(cfg.guard_name ?? "");
  const [gaiEndpointMode, setGaiEndpointMode] = useState<"validate" | "openai_proxy">(
    (cfg.endpoint_mode as "validate" | "openai_proxy") ?? "validate",
  );
  const [validatorsText, setValidatorsText] = useState((cfg.validators ?? []).join(", "));
  const [onFail, setOnFail] = useState<"exception" | "fix" | "filter" | "refrain" | "noop">(
    (cfg.on_fail as "exception" | "fix" | "filter" | "refrain" | "noop") ?? "exception",
  );
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const pmeta = meta.providers.find((p) => p.id === provider) ?? null;
  const steps = pmeta?.steps ?? ["basic"];
  const key = steps[step];
  const last = step === steps.length - 1;
  const providerOptions = useMemo(() => meta.providers.map((p) => ({ value: p.id, label: p.label, hint: undefined })), [meta]);

  function validate(k: string): string | null {
    if (k === "basic") {
      if (!name.trim()) return "Enter a guardrail name.";
      if (!provider) return "Choose a provider.";
    }
    if (k === "patterns" && provider === "caju_content_filter" && steps[steps.length - 1] === "words") return null;
    if (k === "entities" && Object.keys(picked).length === 0) return "Select at least one entity.";
    if (k === "limits" && !maxChars.trim() && !rpm.trim()) return "Set at least one limit.";
    if (k === "nemo") {
      if (!nemoUrl.trim()) return "Enter the NeMo endpoint URL.";
      if (!nemoConfigId.trim()) return "Enter the NeMo config ID.";
    }
    if (k === "guardrails_ai") {
      if (!gaiUrl.trim()) return "Enter the guardrails-api URL.";
      if (!guardName.trim()) return "Enter the guard name.";
    }
    return null;
  }

  function buildConfig(): GuardrailConfig {
    switch (provider) {
      case "caju_content_filter": return { patterns, words };
      case "caju_pii": return { entities: Object.entries(picked).map(([entity, action]) => ({ entity, action })), threshold };
      case "caju_secrets": return { action: secretAction };
      case "caju_output_validation": return { html_action: htmlAction, sql_action: sqlAction };
      case "caju_limits": return {
        max_chars: maxChars.trim() ? Number(maxChars) : null,
        requests_per_minute: rpm.trim() ? Number(rpm) : null,
      };
      case "nemo_guardrails": return {
        endpoint_url: nemoUrl.trim(),
        api_mode: nemoApiMode,
        config_id: nemoConfigId.trim(),
        rails: nemoRails.split(",").map((s) => s.trim()).filter(Boolean),
        auth_header_env: authHeaderEnv.trim() || null,
        timeout_ms: Number(timeoutMs),
        fail_mode: failMode,
      };
      case "guardrails_ai": return {
        endpoint_url: gaiUrl.trim(),
        guard_name: guardName.trim(),
        endpoint_mode: gaiEndpointMode,
        validators: validatorsText.split(",").map((s) => s.trim()).filter(Boolean),
        on_fail: onFail,
        auth_header_env: authHeaderEnv.trim() || null,
        timeout_ms: Number(timeoutMs),
        fail_mode: failMode,
      };
      default: return {};
    }
  }

  function next() {
    const err = validate(key);
    setError(err);
    if (!err) setStep(step + 1);
  }

  async function save() {
    for (const k of steps) {
      const err = validate(k);
      if (err) { setError(err); setStep(steps.indexOf(k)); return; }
    }
    if (provider === "caju_content_filter" && patterns.length + words.length === 0) {
      setError("Add at least one pattern or blocked word.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const body = { name: name.trim(), provider: provider as string, mode, always_on: alwaysOn, config: buildConfig() };
      const saved = initial
        ? await updateGuardrail(initial.id, body, scopeTenant)
        : await createGuardrail(body, scopeTenant);
      onSaved(saved);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  function pickProvider(id: string) {
    setProvider(id);
    const p = meta.providers.find((x) => x.id === id);
    if (p && !initial) setMode(p.default_mode);
    setStep(0);
  }

  return (
    <Modal title={initial ? "Edit guardrail" : "Add guardrail"} onClose={onClose}
      footer={<>
        <button type="button" className="btn" onClick={onClose}>Cancel</button>
        <div className="right">
          {step > 0 ? <button type="button" className="btn" onClick={() => { setError(null); setStep(step - 1); }}>Back</button> : null}
          {!last ? <button type="button" className="btn btn-primary" onClick={next}>Next</button> : null}
          {last ? <button type="button" className="btn btn-primary" disabled={saving} onClick={() => void save()}>
            {saving ? "Saving…" : initial ? "Save changes" : "Create guardrail"}
          </button> : null}
        </div>
      </>}>
      <Steps steps={steps} current={step} />
      <div className="modal-body" style={{ minHeight: 360 }}>
        {error ? <div className="alert alert-error" role="alert" style={{ marginBottom: 14 }}>{error}</div> : null}

        {key === "basic" ? (
          <div>
            <Field label="Guardrail name" required>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. lgpd-input-filter" />
            </Field>
            <Field label="Provider" required hint={pmeta?.description}>
              {defaultProvider ? (
                <input className="input input-readonly" readOnly value={pmeta?.label ?? provider ?? ""} />
              ) : (
                <Select searchable value={provider} options={providerOptions} onChange={pickProvider} placeholder="Choose a provider" ariaLabel="Provider" />
              )}
            </Field>
            <Field label="Mode" required tip="pre_call runs before the model (input). post_call runs after (output). logging_only evaluates and logs to Monitoring without blocking or masking.">
              <Select value={mode} options={MODE_OPTIONS} onChange={(v) => setMode(v as Mode)} ariaLabel="Mode"
                renderValue={(o) => <ModeTag mode={o.value} />} />
            </Field>
            <div className="field">
              <label>
                Always on
                <Tooltip text="When enabled, the guardrail applies to every /v1/guardrail call without listing it in 'guardrails'." />
              </label>
              <Toggle on={alwaysOn} onChange={setAlwaysOn} label="Always on" />
            </div>
            {provider === "caju_prompt_injection" ? (
              <div className="callout">This provider has no extra configuration: it uses pipeline injection and system-prompt rules (pt-BR and English).</div>
            ) : null}
            {provider === "nemo_guardrails" || provider === "guardrails_ai" ? (
              <div className="callout">
                API tokens are never stored in SQLite. Set <span className="mono">auth_header_env</span> to the name of
                a server environment variable that holds the bearer token.
              </div>
            ) : null}
          </div>
        ) : null}

        {key === "patterns" ? <PatternsStep meta={meta} patterns={patterns} setPatterns={setPatterns} /> : null}
        {key === "words" ? <WordsStep words={words} setWords={setWords} /> : null}
        {key === "entities" ? <EntitiesStep meta={meta} picked={picked} setPicked={setPicked} threshold={threshold} setThreshold={setThreshold} /> : null}
        {key === "secrets" ? (
          <div>
            <h3 className="section-title">Secrets</h3>
            <p className="hint" style={{ marginBottom: 14 }}>API keys, tokens, JWTs, private keys, passwords, and connection strings.</p>
            <ChoiceCards<RuleAction> value={secretAction} onChange={setSecretAction} options={[
              { value: "MASK", title: "Mask", text: "Replace the secret with <SECRET:TYPE> and let the call continue." },
              { value: "BLOCK", title: "Block", text: "Stop the call when any secret is found." },
            ]} />
          </div>
        ) : null}
        {key === "limits" ? (
          <div>
            <h3 className="section-title">Consumption limits</h3>
            <p className="hint" style={{ marginBottom: 14 }}>
              When exceeded, the call is rejected with HTTP 429, <span className="mono">reason: &quot;excessive_consumption&quot;</span>, and the <span className="mono">Retry-After</span> header.
            </p>
            <Field label="Maximum input size (characters)" hint="Measured on the original text, before normalization. Global default: 24,000.">
              <input className="input" type="number" min={1} style={{ maxWidth: 200 }} value={maxChars} onChange={(e) => setMaxChars(e.target.value)} placeholder="No custom limit" />
            </Field>
            <Field label="Requests per minute per key" tip="Counted by the authentication key (or IP when no key), never by tenant in the request body." hint="Leave empty for no limit on this guardrail.">
              <input className="input" type="number" min={1} style={{ maxWidth: 200 }} value={rpm} onChange={(e) => setRpm(e.target.value)} placeholder="No limit" />
            </Field>
          </div>
        ) : null}

        {key === "nemo" ? (
          <div>
            <h3 className="section-title">NeMo IORails</h3>
            <Field label="Endpoint URL" required>
              <input className="input mono" value={nemoUrl} onChange={(e) => setNemoUrl(e.target.value)} />
            </Field>
            <Field label="API mode" required>
              <ChoiceCards value={nemoApiMode} onChange={setNemoApiMode} options={[
                { value: "checks_api", title: "Checks API", text: "POST /v1/checks with config_id and optional rails." },
                { value: "openai_gateway", title: "OpenAI / LiteLLM gateway", text: "POST /v1/chat/completions with IORails metadata." },
              ]} />
            </Field>
            <Field label="Config ID" required>
              <input className="input mono" value={nemoConfigId} onChange={(e) => setNemoConfigId(e.target.value)} />
            </Field>
            <Field label="Rails (comma-separated)" hint="Optional input/output/tool rails.">
              <input className="input" value={nemoRails} onChange={(e) => setNemoRails(e.target.value)} placeholder="input-jailbreak, output-pii" />
            </Field>
            <Field label="Auth header env var" hint="Environment variable name for Bearer token (optional).">
              <input className="input mono" value={authHeaderEnv} onChange={(e) => setAuthHeaderEnv(e.target.value)} placeholder="NEMO_GUARDRAILS_TOKEN" />
            </Field>
            <Field label="Timeout (ms)" required>
              <input className="input" type="number" min={200} max={15000} style={{ maxWidth: 200 }} value={timeoutMs} onChange={(e) => setTimeoutMs(e.target.value)} />
            </Field>
            <Field label="Fail mode">
              <ChoiceCards value={failMode} onChange={setFailMode} options={[
                { value: "open", title: "Open", text: "Continue with a shadow finding on errors." },
                { value: "closed", title: "Closed", text: "Block with nemo_error." },
              ]} />
            </Field>
          </div>
        ) : null}

        {key === "guardrails_ai" ? (
          <div>
            <h3 className="section-title">Guardrails AI API</h3>
            <Field label="Base URL" required>
              <input className="input mono" value={gaiUrl} onChange={(e) => setGaiUrl(e.target.value)} />
            </Field>
            <Field label="Guard name" required>
              <input className="input mono" value={guardName} onChange={(e) => setGuardName(e.target.value)} placeholder="caju-structured-output" />
            </Field>
            <Field label="Endpoint mode" required>
              <ChoiceCards value={gaiEndpointMode} onChange={setGaiEndpointMode} options={[
                { value: "validate", title: "Validate", text: "POST /guards/{guard_name}/validate" },
                { value: "openai_proxy", title: "OpenAI proxy", text: "/guards/{guard_name}/openai/v1/chat/completions" },
              ]} />
            </Field>
            <Field label="Local validators (PyPI)" hint="Comma-separated guardrails-ai-* package names for metadata.">
              <input className="input" value={validatorsText} onChange={(e) => setValidatorsText(e.target.value)} />
            </Field>
            <Field label="On fail mapping" required>
              <ChoiceCards value={onFail} onChange={setOnFail} options={[
                { value: "exception", title: "exception", text: "Block the call." },
                { value: "refrain", title: "refrain", text: "Block (no model output)." },
                { value: "fix", title: "fix", text: "Use validated_output as masked text." },
                { value: "filter", title: "filter", text: "Same as fix when validated_output is present." },
                { value: "noop", title: "noop", text: "Allow with audit finding only." },
              ]} />
            </Field>
            <Field label="Auth header env var">
              <input className="input mono" value={authHeaderEnv} onChange={(e) => setAuthHeaderEnv(e.target.value)} placeholder="GUARDRAILS_AI_TOKEN" />
            </Field>
            <Field label="Timeout (ms)" required>
              <input className="input" type="number" min={200} max={15000} style={{ maxWidth: 200 }} value={timeoutMs} onChange={(e) => setTimeoutMs(e.target.value)} />
            </Field>
            <Field label="Fail mode">
              <ChoiceCards value={failMode} onChange={setFailMode} options={[
                { value: "open", title: "Open", text: "Continue on HTTP errors." },
                { value: "closed", title: "Closed", text: "Block with guardrails_ai_error." },
              ]} />
            </Field>
          </div>
        ) : null}

        {key === "output" ? (
          <div>
            <h3 className="section-title">Output validation</h3>
            <p className="hint" style={{ marginBottom: 14 }}>Applied to model responses. Recommended with <span className="mono">post_call</span> mode.</p>
            <Field label="Unsafe HTML / markdown">
              <ChoiceCards<"sanitize" | "block"> value={htmlAction} onChange={setHtmlAction} options={[
                { value: "sanitize", title: "Sanitize", text: "Remove script, on*, iframe, and javascript: links; return the rest." },
                { value: "block", title: "Block", text: "Block the entire response." },
              ]} />
            </Field>
            <Field label="Destructive SQL">
              <ChoiceCards<"block" | "allow"> value={sqlAction} onChange={setSqlAction} options={[
                { value: "block", title: "Block", text: "DROP, TRUNCATE, and DELETE without WHERE in SQL code blocks." },
                { value: "allow", title: "Allow", text: "Do not validate SQL." },
              ]} />
            </Field>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}