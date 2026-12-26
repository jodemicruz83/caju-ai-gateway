import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  fetchGatewayConfig,
  fetchGatewayEvents,
  rotateTenantGatewayKey,
  saveGatewayConfig,
  testGatewayWebhook,
  type GatewayConfig,
  type GatewayEnvelope,
  type GatewayTestResult,
  type MonitoringEvent,
  type SessionInfo,
} from "./api";
import { useTenantScope } from "./tenantScope";
import { Field, Icon, PageShell, SegmentedControl, Toggle } from "./ui";

const PROVIDERS = [
  { value: "bedrock", label: "Amazon Bedrock" },
  { value: "openai", label: "OpenAI" },
  { value: "anthropic", label: "Anthropic" },
  { value: "openrouter", label: "OpenRouter" },
  { value: "groq", label: "Groq" },
  { value: "openai_compatible", label: "OpenAI-compatible" },
] as const;

type ProviderValue = (typeof PROVIDERS)[number]["value"];

const PROVIDER_DEFAULTS: Record<
  ProviderValue,
  { provider_key_env: string | null; default_model: string; suggested_models: string[] }
> = {
  bedrock: {
    provider_key_env: null,
    default_model: "meta.llama3-1-8b-instruct-v1:0",
    suggested_models: ["meta.llama3-1-8b-instruct-v1:0", "anthropic.claude-3-5-sonnet-20241022-v2:0"],
  },
  openai: {
    provider_key_env: "OPENAI_API_KEY",
    default_model: "gpt-4o-mini",
    suggested_models: ["gpt-4o-mini", "gpt-4o"],
  },
  anthropic: {
    provider_key_env: "ANTHROPIC_API_KEY",
    default_model: "claude-3-5-sonnet-20241022",
    suggested_models: ["claude-3-5-sonnet-20241022", "claude-3-5-haiku-20241022"],
  },
  openrouter: {
    provider_key_env: "OPENROUTER_API_KEY",
    default_model: "openai/gpt-4o-mini",
    suggested_models: ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"],
  },
  groq: {
    provider_key_env: "GROQ_API_KEY",
    default_model: "openai/gpt-oss-120b",
    suggested_models: ["openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b"],
  },
  openai_compatible: {
    provider_key_env: "OPENAI_API_KEY",
    default_model: "gpt-4o-mini",
    suggested_models: ["gpt-4o-mini"],
  },
};

function prettyJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

async function copyText(text: string): Promise<void> {
  await navigator.clipboard?.writeText(text);
}

export function GatewayPage({ session }: { session: SessionInfo }) {
  const { tenantId: scopeTenantId, isPlatform } = useTenantScope();
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);
  const [envelope, setEnvelope] = useState<GatewayEnvelope | null>(null);
  const [config, setConfig] = useState<GatewayConfig | null>(null);
  const [events, setEvents] = useState<MonitoringEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [allowedRaw, setAllowedRaw] = useState("");
  const [testStage, setTestStage] = useState<"beforeRequestHook" | "afterRequestHook">("beforeRequestHook");
  const [testText, setTestText] = useState("Hello from the gateway playground.");
  const [testResult, setTestResult] = useState<GatewayTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const tenantId = isPlatform ? scopeTenantId : session.tenant_id ?? "default";

  const load = useCallback(async () => {
    try {
      const [env, ev] = await Promise.all([
        fetchGatewayConfig(tenantId),
        fetchGatewayEvents(tenantId),
      ]);
      setEnvelope(env);
      setConfig(env.config);
      setAllowedRaw((env.config.allowed_models ?? []).join("\n"));
      setEvents(ev.events);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load gateway settings");
    }
  }, [tenantId]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 12_000);
    return () => window.clearInterval(id);
  }, [load]);

  const portkeyJson = useMemo(() => prettyJson(envelope?.portkey_config ?? {}), [envelope]);
  const opencodeJson = useMemo(() => prettyJson(envelope?.opencode_snippet ?? {}), [envelope]);

  function parseAllowedModels(raw: string): string[] {
    const parts = raw
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return [...new Set(parts)];
  }

  async function onSave() {
    if (!config) return;
    setSaving(true);
    setStatus(null);
    try {
      const body = {
        ...config,
        allowed_models: parseAllowedModels(allowedRaw),
      };
      const saved = await saveGatewayConfig(tenantId, body);
      setEnvelope(saved);
      setConfig(saved.config);
      setAllowedRaw((saved.config.allowed_models ?? []).join("\n"));
      setStatus("Gateway configuration saved.");
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save gateway configuration");
    } finally {
      setSaving(false);
    }
  }

  async function runTest() {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await testGatewayWebhook({ stage: testStage, text: testText });
      setTestResult(res);
      setError(null);
      void load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Webhook test failed");
    } finally {
      setTesting(false);
    }
  }

  async function onCopy(key: string, text: string) {
    try {
      await copyText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      setCopiedKey(null);
    }
  }

  function patch<K extends keyof GatewayConfig>(key: K, value: GatewayConfig[K]) {
    setConfig((c) => (c ? { ...c, [key]: value } : c));
  }

  function onProviderChange(next: GatewayConfig["provider"]) {
    const defs = PROVIDER_DEFAULTS[next];
    setConfig((c) => {
      if (!c) return c;
      return {
        ...c,
        provider: next,
        provider_key_env: defs.provider_key_env,
        default_model: defs.default_model,
        region: next === "bedrock" ? c.region ?? "sa-east-1" : null,
      };
    });
    setAllowedRaw(defs.suggested_models.join("\n"));
  }

  return (
    <PageShell
      title="Gateway"
      subtitle="Portkey Gateway + OpenCode wiring for your tenant. API keys and cloud credentials stay in server environment variables or IAM roles — never in this UI or database."
    >

      {error ? (
        <div className="rounded-xl border border-[var(--cashew)]/40 bg-[var(--cashew)]/10 px-4 py-3 text-sm">{error}</div>
      ) : null}
      {status ? (
        <div className="rounded-xl border border-[var(--leaf)]/40 bg-[var(--leaf)]/10 px-4 py-3 text-sm">{status}</div>
      ) : null}
      <section className="card card-pad-lg space-y-4">
        <div>
          <h3 className="font-display text-lg font-semibold">Tenant Gateway API Key</h3>
          <p className="text-xs text-[var(--muted)] mt-1">
            Used as <span className="mono">X-Api-Key</span> on Portkey webhooks for tenant <b>{tenantId}</b>. Stored as HMAC hash only; plaintext is shown once after creation or rotation.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <span className="mono text-sm">
              {config?.tenant_app_key?.key_prefix ? `${config.tenant_app_key.key_prefix}…` : "No active key"}
            </span>
            <button
              type="button"
              className="btn btn-ghost text-xs"
              disabled={rotating}
              onClick={async () => {
                setRotating(true);
                try {
                  const row = await rotateTenantGatewayKey(tenantId);
                  setRevealedKey(row.api_key);
                  setStatus("Rotated gateway API key — copy it now.");
                  await load();
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Failed to rotate key");
                } finally {
                  setRotating(false);
                }
              }}
            >
              {rotating ? "Rotating…" : "Rotate API key"}
            </button>
            {revealedKey ? (
              <button type="button" className="btn btn-primary text-xs" onClick={() => void copyText(revealedKey)}>
                Copy
              </button>
            ) : null}
          </div>
          {revealedKey ? (
            <pre className="mt-2 rounded-lg bg-[var(--panel-2)] p-3 text-xs break-all">{revealedKey}</pre>
          ) : null}
        </div>
        <div className="grid gap-2 md:grid-cols-2 text-sm">
          <div className="rounded-xl border border-[var(--line)] px-3 py-2">
            <span className="text-[var(--muted)]">Groq (primary) env</span>
            <div className="font-semibold">
              {config?.groq_env_configured ? "Configured on server" : "Not set on server"}
            </div>
          </div>
          <div className="rounded-xl border border-[var(--line)] px-3 py-2">
            <span className="text-[var(--muted)]">OpenRouter (fallback) env</span>
            <div className="font-semibold">
              {config?.openrouter_env_configured ? "Configured on server" : "Not set on server"}
            </div>
          </div>
        </div>
      </section>

      <section className="card card-pad-lg">
        <h3 className="font-display mb-4 text-lg font-semibold">Gateway configuration</h3>
        {!config ? (
          <p className="text-sm text-[var(--muted)]">Loading…</p>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Upstream provider" required>
              <select
                className="input"
                value={config.provider}
                onChange={(e) => onProviderChange(e.target.value as GatewayConfig["provider"])}
              >
                {PROVIDERS.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label}
                  </option>
                ))}
              </select>
            </Field>
            {config.provider === "bedrock" ? (
              <Field label="AWS region (Bedrock)" hint="Used when provider is Bedrock.">
                <input
                  className="input"
                  value={config.region ?? ""}
                  onChange={(e) => patch("region", e.target.value || null)}
                />
              </Field>
            ) : null}
            <Field
              label="Upstream base URL"
              hint="Required for OpenAI-compatible providers (http/https)."
            >
              <input
                className="input"
                value={config.upstream_base_url ?? ""}
                onChange={(e) => patch("upstream_base_url", e.target.value || null)}
                placeholder="https://api.example.com/v1"
              />
            </Field>
            <Field label="Gateway public URL" hint="OpenCode / clients reach Portkey here (OpenAI-compatible /v1).">
              <input
                className="input"
                value={config.gateway_public_url}
                onChange={(e) => patch("gateway_public_url", e.target.value)}
                placeholder="https://caju-guardrails.example.com/gateway/v1"
              />
            </Field>
            <Field label="Webhook internal URL" hint="Portkey calls Caju on your Docker/K8s network.">
              <input
                className="input"
                value={config.webhook_internal_url}
                onChange={(e) => patch("webhook_internal_url", e.target.value)}
              />
            </Field>
            <Field label="Default model">
              <input
                className="input"
                value={config.default_model}
                onChange={(e) => patch("default_model", e.target.value)}
              />
            </Field>
            <Field label="Allowed models" hint="One model id per line or comma-separated. Empty uses default model only.">
              <textarea className="input" rows={3} value={allowedRaw} onChange={(e) => setAllowedRaw(e.target.value)} />
            </Field>
            <Field
              label="Provider key env var"
              hint="Name of the environment variable on the gateway host (e.g. OPENAI_API_KEY). Never paste the secret here."
            >
              <input
                className="input"
                value={config.provider_key_env ?? ""}
                onChange={(e) => patch("provider_key_env", e.target.value || null)}
                placeholder="OPENAI_API_KEY"
              />
            </Field>
            <MotionGrid>
              <HookToggle
                label="Before-request hook"
                on={config.before_request_enabled}
                onChange={(v) => patch("before_request_enabled", v)}
              />
              <HookToggle
                label="After-request hook"
                on={config.after_request_enabled}
                onChange={(v) => patch("after_request_enabled", v)}
              />
              <HookToggle label="Deny on block" on={config.deny_on_block} onChange={(v) => patch("deny_on_block", v)} />
              <HookToggle label="Fail on webhook error" on={config.fail_on_error} onChange={(v) => patch("fail_on_error", v)} />
              <HookToggle
                label="Strict OpenAI compliance"
                on={config.strict_open_ai_compliance}
                onChange={(v) => patch("strict_open_ai_compliance", v)}
              />
            </MotionGrid>
            <Field label="Webhook timeout (ms)" hint="500–30000">
              <input
                className="input"
                type="number"
                min={500}
                max={30000}
                value={config.timeout_ms}
                onChange={(e) => patch("timeout_ms", Number(e.target.value))}
              />
            </Field>
            <div className="md:col-span-2 flex flex-wrap items-center gap-3 pt-2">
              <button type="button" className="btn btn-primary" disabled={saving} onClick={() => void onSave()}>
                {saving ? "Saving…" : "Save configuration"}
              </button>
              {config.saved ? (
                <span className="text-xs text-[var(--muted)]">Saved{config.updated_at ? ` · ${config.updated_at}` : ""}</span>
              ) : (
                <span className="text-xs text-[var(--muted)]">Using defaults (not persisted yet)</span>
              )}
            </div>
          </div>
        )}
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <SnippetCard
          copyKey="portkey"
          copied={copiedKey === "portkey"}
          title="x-portkey-config"
          subtitle="Attach as the x-portkey-config header or Portkey config file."
          text={portkeyJson}
          onCopy={() => void onCopy("portkey", portkeyJson)}
        />
        <SnippetCard
          copyKey="opencode"
          copied={copiedKey === "opencode"}
          title="opencode.json provider"
          subtitle="Custom provider block for OpenCode."
          text={opencodeJson}
          onCopy={() => void onCopy("opencode", opencodeJson)}
        />
      </section>
      <p className="text-xs text-[var(--muted)]">
        Portkey does not run after-request hooks on individual SSE chunks when <code>stream: true</code>. Before-request
        hooks always run.
      </p>

      <section className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-[var(--line)] bg-white p-5">
          <h3 className="font-display mb-3 text-lg font-semibold">Webhook playground</h3>
          {config ? (
            <p className="mb-3 text-xs text-[var(--muted)]">
              Active upstream: <strong>{config.provider}</strong>
              {config.provider_key_env ? ` · key env: ${config.provider_key_env}` : ""}
              {config.default_model ? ` · default model: ${config.default_model}` : ""}
            </p>
          ) : null}
          <div className="mb-3">
            <SegmentedControl
              value={testStage}
              options={[
                { id: "beforeRequestHook", label: "Before-request" },
                { id: "afterRequestHook", label: "After-request" },
              ]}
              onChange={setTestStage}
              ariaLabel="Webhook stage"
            />
          </div>
          <textarea
            className="textarea"
            rows={3}
            value={testText}
            onChange={(e) => setTestText(e.target.value)}
            aria-label="Test text"
          />
          <button
            type="button"
            className="btn btn-primary mt-3"
            disabled={testing || !testText.trim()}
            onClick={() => void runTest()}
          >
            {testing ? "Running…" : "Run webhook test"}
          </button>
          {testResult ? (
            <div className="mt-4 space-y-2 text-sm">
              <VerdictBadge verdict={testResult.verdict} />
              <div>
                <span className="text-[var(--muted)]">Masked / output: </span>
                <code className="text-xs">{testResult.masked_text}</code>
              </div>
              <div className="text-xs text-[var(--muted)]">
                Latency: {testResult.latency_ms} ms · Action: {testResult.action}
                {testResult.blocked_reason ? ` · ${testResult.blocked_reason}` : ""}
              </div>
              {Object.keys(testResult.findings.masked_entity_count ?? {}).length ? (
                <div className="text-xs">
                  Findings: {JSON.stringify(testResult.findings.masked_entity_count)}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>

        <div className="rounded-2xl border border-[var(--line)] bg-white p-5">
          <h3 className="font-display mb-3 text-lg font-semibold">Recent activity</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[var(--muted)]">
                <tr className="border-b border-[var(--line)]">
                  <th className="py-2 pr-2">Time</th>
                  <th className="py-2 pr-2">Outcome</th>
                  <th className="py-2 pr-2">Stage</th>
                  <th className="py-2">Latency</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-4 text-[var(--muted)]">
                      No recent guardrail events for this tenant.
                    </td>
                  </tr>
                ) : (
                  events.slice(0, 25).map((e) => (
                    <tr key={`${e.ts_ms}-${e.endpoint}`} className="border-b border-[var(--line)] last:border-b-0">
                      <td className="py-2 pr-2 font-mono">{new Date(e.ts_ms).toLocaleTimeString()}</td>
                      <td className="py-2 pr-2">{e.outcome}</td>
                      <td className="py-2 pr-2">{e.input_type}</td>
                      <td className="py-2">{Math.round(e.latency_ms)} ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </PageShell>
  );
}

function MotionGrid({ children }: { children: ReactNode }) {
  return <div className="md:col-span-2 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{children}</div>;
}

function HookToggle({ label, on, onChange }: { label: string; on: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-center justify-between gap-3 rounded-xl border border-[var(--line)] px-3 py-2 text-sm">
      <span>{label}</span>
      <Toggle on={on} onChange={onChange} label={label} />
    </label>
  );
}

function SnippetCard({
  title,
  subtitle,
  text,
  onCopy,
  copied,
}: {
  copyKey?: string;
  copied?: boolean;
  title: string;
  subtitle: string;
  text: string;
  onCopy: () => void;
}) {
  return (
    <div className="rounded-2xl border border-[var(--line)] bg-white p-5">
      <div className="mb-2 flex items-start justify-between gap-2">
        <div>
          <h3 className="font-display text-lg font-semibold">{title}</h3>
          <p className="text-xs text-[var(--muted)]">{subtitle}</p>
        </div>
        <button type="button" className="btn btn-ghost text-xs" onClick={onCopy}>
          <Icon name="copy" size={14} /> {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="max-h-64 overflow-auto rounded-lg bg-[var(--panel-2)] p-3 text-xs">{text}</pre>
    </div>
  );
}

function VerdictBadge({ verdict }: { verdict: string }) {
  const cls =
    verdict === "BLOCK"
      ? "bg-[var(--cashew)]/15 text-[var(--cashew)]"
      : verdict === "MASK"
        ? "bg-[var(--sand)]/15 text-[var(--sand)]"
        : "bg-[var(--leaf)]/15 text-[var(--leaf)]";
  return (
    <span className={`inline-block rounded-lg px-2 py-1 text-xs font-semibold uppercase tracking-wide ${cls}`}>
      {verdict}
    </span>
  );
}