export type FeatureFlag = {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  category: string;
};

export type EffectiveFeatureFlag = FeatureFlag & {
  default_enabled: boolean;
  overridden: boolean;
};

export type ProductMode = "open_gateway_only" | "none";

export type FeaturesPayload = {
  open_gateway: boolean;
  mode: ProductMode;
  product_set?: string[];
  active_profile: string;
  features: EffectiveFeatureFlag[];
};

export type AuditEvent = {
  event_id: string;
  timestamp_ms: number;
  event_type: string;
  profile: string;
  input_type: string;
  entity_counts: Record<string, number>;
  injection_rules: string[];
  latency_ms?: number | null;
  outcome: string;
};

export type AgentInfo = {
  id: string;
  description: string;
  permissions: string[];
  kind?: string;
  connector_type?: string;
  mode?: string;
  health?: { status: string; detail: string };
};

export type Overview = {
  product: string;
  brand: string;
  uptime_seconds: number;
  totals: Record<string, number>;
  entity_counts: Record<string, number>;
  avg_latency_ms: number;
  last_scan_at_ms: number | null;
  active_profile: string;
  features: EffectiveFeatureFlag[];
  recent_events: AuditEvent[];
  agents?: AgentInfo[];
};

function errorMessage(text: string): string {
  try {
    const body = JSON.parse(text) as { detail?: unknown };
    const d = body.detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) {
      return d
        .map((e: { loc?: string[]; msg?: string }) => {
          const where = (e.loc ?? []).filter((p) => p !== "body").join(" › ");
          return where ? `${where}: ${e.msg}` : String(e.msg);
        })
        .join("; ");
    }
  } catch {
    /* plain text */
  }
  return text;
}

import { apiFetch, authHeaders } from "./auth";

async function parse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text();
    throw new Error(errorMessage(text) || res.statusText);
  }
  return res.json() as Promise<T>;
}

export type SessionInfo = {
  role: string;
  tenant_id: string | null;
  tenant_name: string | null;
  key_prefix: string;
  email?: string | null;
};

export type AuthMe = {
  user_id: string;
  email: string;
  role: string;
  tenant_id: string | null;
  tenant_name: string | null;
  stage: string;
  csrf_token: string;
  mfa_enabled: boolean;
};

export function fetchAuthMe(): Promise<AuthMe> {
  return apiFetch("/api/auth/me").then((r) => parse<AuthMe>(r));
}

export function fetchSession(): Promise<SessionInfo> {
  return apiFetch("/api/session").then((r) => parse<SessionInfo>(r));
}

export function fetchOverview(tenantId?: string): Promise<Overview> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/dashboard/overview${q}`).then((r) => parse<Overview>(r));
}

export function fetchFeatures(tenantId?: string): Promise<FeaturesPayload> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/features${q}`).then((r) => parse<FeaturesPayload>(r));
}

export function toggleFeature(id: string, enabled: boolean, tenantId?: string): Promise<{ feature: EffectiveFeatureFlag }> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/features/${id}${q}`, {
    method: "PATCH",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ enabled }),
  }).then((r) => parse(r));
}

export function resetFeature(id: string, tenantId?: string): Promise<{ feature: EffectiveFeatureFlag }> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/features/${id}${q}`, {
    method: "PATCH",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ reset: true }),
  }).then((r) => parse(r));
}

export function setProfile(profile: string): Promise<{ active_profile: string }> {
  return apiFetch("/api/settings/profile", {
    method: "PUT",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ profile }),
  }).then((r) => parse(r));
}

function tenantQuery(tenantId?: string): string {
  return tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
}

export async function downloadGuardrailsExport(tenantId?: string): Promise<void> {
  const res = await apiFetch(`/api/guardrails/export${tenantQuery(tenantId)}`);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(errorMessage(text) || res.statusText);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = "guardrails-export.yaml";
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

export type MonitoringPeriod = "1h" | "24h" | "7d" | "custom";

export type MonitoringOutcome =
  | "PASSED"
  | "GUARDRAIL_INTERVENED"
  | "BLOCKED"
  | "RATE_LIMITED";

export type MonitoringEvent = {
  ts_ms: number;
  endpoint: string;
  input_type: string;
  profile: string;
  outcome: MonitoringOutcome;
  blocked_reason: string | null;
  entity_counts: Record<string, number>;
  latency_ms: number;
  tenant_id?: string | null;
  detector?: string | null;
  guardrail?: string | null;
  guardrail_hits?: GuardrailHit[];
  category?: string | null;
  owasp_category?: string | null;
  rate_limit_kind?: string | null;
  entity_actions?: Record<string, string>;
};

export type GuardrailHit = {
  id: string;
  name: string;
  mode: string;
  action: string;
  rule: string | null;
  enforced: boolean;
};

export type MonitoringSummary = {
  period: string;
  since_ms: number;
  now_ms: number;
  bucket_seconds: number;
  total: number;
  by_outcome: Record<MonitoringOutcome, number>;
  timeseries: ({ bucket_ms: number } & Record<MonitoringOutcome, number>)[];
  top_blocked_reasons: { reason: string; count: number }[];
  entities: { entity: string; count: number }[];
  latency_ms: { p50: number | null; p95: number | null };
  by_guardrail?: {
    guardrail: string;
    total: number;
    blocked: number;
    intervened: number;
    rate_limited: number;
  }[];
  by_category?: {
    category: string;
    total: number;
    blocked: number;
    intervened: number;
    rate_limited: number;
  }[];
  recent: MonitoringEvent[];
};

export type MonitoringQuery = {
  period?: MonitoringPeriod;
  tenant_id?: string;
  from_ms?: number;
  to_ms?: number;
};

function monitoringQuery(params: MonitoringQuery): string {
  const q = new URLSearchParams();
  if (params.period && params.period !== "custom") q.set("period", params.period);
  if (params.from_ms != null) q.set("from", String(params.from_ms));
  if (params.to_ms != null) q.set("to", String(params.to_ms));
  if (params.tenant_id) q.set("tenant_id", params.tenant_id);
  return q.toString();
}

export function fetchMonitoring(params: MonitoringQuery): Promise<MonitoringSummary> {
  const qs = monitoringQuery(params.period === "custom" ? params : { ...params, period: params.period ?? "24h" });
  return apiFetch(`/api/monitoring/summary?${qs}`).then((r) => parse<MonitoringSummary>(r));
}

export type PlatformTenant = { id: string; name: string; created_at?: string; created_ms?: number };

export function fetchPlatformTenants(): Promise<PlatformTenant[]> {
  return apiFetch("/api/tenants")
    .then((r) => parse<{ tenants: PlatformTenant[] }>(r))
    .then((d) => d.tenants);
}

export function createPlatformTenant(name: string): Promise<{
  id: string;
  name: string;
  created_at: string;
  tenant_app_key?: { id: string; key_prefix: string; api_key: string };
}> {
  return apiFetch("/api/tenants", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ name }),
  }).then((r) => parse(r));
}

export function rotateTenantGatewayKey(tenantId?: string): Promise<{
  id: string;
  tenant_id: string;
  key_prefix: string;
  api_key: string;
}> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/gateway/tenant-app-key/rotate${q}`, { method: "POST" }).then((r) => parse(r));
}

export type EngineStatusRow = {
  provider: string;
  feature_id: string | null;
  badge: string;
  detail: string;
  live: boolean;
};

export function fetchEnginesStatus(tenantId?: string): Promise<{
  tenant_id: string;
  engines: EngineStatusRow[];
  env: { groq_env_configured: boolean; openrouter_env_configured: boolean };
}> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/engines/status${q}`).then((r) => parse(r));
}

export type PlatformManagedEngineState = {
  provider: string;
  guardrail_id: string;
  name: string;
  platform_managed: boolean;
  enabled: boolean;
  endpoint_url_override: string;
  resolved_endpoint_url: string;
  connection_badge: "Connected" | "Not Deployed";
  deployed: boolean;
};

export function fetchPlatformManagedEngine(
  provider: "nemo_guardrails" | "guardrails_ai",
  tenantId?: string,
): Promise<PlatformManagedEngineState> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/engines/platform-managed/${encodeURIComponent(provider)}${q}`).then((r) =>
    parse<PlatformManagedEngineState>(r),
  );
}

export function updatePlatformManagedEngine(
  provider: "nemo_guardrails" | "guardrails_ai",
  body: { enabled: boolean; endpoint_url?: string },
  tenantId?: string,
): Promise<PlatformManagedEngineState & { guardrail: Guardrail }> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/engines/platform-managed/${encodeURIComponent(provider)}${q}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }).then((r) => parse(r));
}

export type CatalogDetector = {
  id: string;
  description: string;
  owasp: string[];
  stage: string;
};

export type OwaspExample = {
  id: string;
  text: string;
  input_type: string;
  expect: string;
};

export type CoverageCategory = {
  id: string;
  name: string;
  cases: number;
  detected: number;
  false_positives?: number;
  status: string;
  detectors?: string[];
  attacks_total?: number;
  attacks_detected?: number;
  benign_total?: number;
  examples?: OwaspExample[];
  status_note?: string;
};

export type CatalogBenchmark = {
  suite: string;
  suite_label?: string;
  product_version?: string;
  measured_at?: string;
  attacks_total?: number;
  attacks_detected?: number;
  false_positives?: number;
  injection_en_detected?: number;
  injection_en_total?: number;
  message?: string;
};

export type CatalogPayload = {
  version: string;
  detectors: CatalogDetector[];
  owasp: { id: string; name: string }[];
  coverage: {
    generated?: boolean;
    categories?: CoverageCategory[] | Record<string, Partial<CoverageCategory>>;
  };
  benchmarks?: CatalogBenchmark[];
};

export function fetchCatalog(): Promise<CatalogPayload> {
  return fetch("/api/catalog").then((r) => parse<CatalogPayload>(r));
}

export function fetchEvents(params: {
  period?: MonitoringPeriod;
  outcome?: string;
  guardrail?: string;
  category?: string;
  limit?: number;
  offset?: number;
  tenant_id?: string;
  from_ms?: number;
  to_ms?: number;
}): Promise<{ events: MonitoringEvent[]; guardrails: string[]; total: number; offset: number }> {
  const q = new URLSearchParams({ limit: String(params.limit ?? 200), offset: String(params.offset ?? 0) });
  if (params.period && params.period !== "custom") q.set("period", params.period);
  if (params.from_ms != null) q.set("from", String(params.from_ms));
  if (params.to_ms != null) q.set("to", String(params.to_ms));
  if (params.outcome) q.set("outcome", params.outcome);
  if (params.guardrail) q.set("guardrail", params.guardrail);
  if (params.category) q.set("category", params.category);
  if (params.tenant_id) q.set("tenant_id", params.tenant_id);
  return apiFetch(`/api/monitoring/events?${q}`).then((r) => parse(r));
}

// ---- Managed guardrails -------------------------------------------------------

export type Mode = "pre_call" | "post_call" | "during_call" | "logging_only";
export type RuleAction = "BLOCK" | "MASK" | "ALLOW";

export type PatternEntry = {
  kind: "predefined" | "custom";
  pattern_id?: string | null;
  name: string;
  regex: string;
  action: RuleAction;
};
export type WordEntry = { word: string; action: RuleAction; description?: string | null };
export type PiiEntry = { entity: string; action: RuleAction };

export type GuardrailConfig = {
  patterns?: PatternEntry[];
  words?: WordEntry[];
  entities?: PiiEntry[];
  threshold?: number;
  action?: RuleAction;
  html_action?: "sanitize" | "block";
  sql_action?: "block" | "allow";
  max_chars?: number | null;
  requests_per_minute?: number | null;
  region?: string;
  guardrail_id?: string;
  guardrail_version?: string;
  timeout_ms?: number;
  fail_mode?: "open" | "closed";
  api_mode?: string;
  role_arn?: string | null;
  external_id?: string | null;
  endpoint_url?: string;
  config_id?: string;
  rails?: string[];
  auth_header_env?: string | null;
  guard_name?: string;
  endpoint_mode?: string;
  validators?: string[];
  on_fail?: string;
};

export type CajuEngineMeta = {
  engine: string;
  pipeline_position: string;
  description: string;
  active_profile: string;
  profiles: string[];
  on_fail_actions: { id: string; label: string }[];
  managed_detectors: { id: string; label: string }[];
  providers: ProviderMeta[];
  feature_flags: EffectiveFeatureFlag[];
};

export function fetchCajuEngineMeta(tenantId?: string): Promise<CajuEngineMeta> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/engines/caju${q}`).then((r) => parse<CajuEngineMeta>(r));
}

export type Guardrail = {
  id: string;
  name: string;
  provider: string;
  mode: Mode;
  always_on: boolean;
  config: GuardrailConfig;
  created_at: string;
  updated_at: string;
};

export type GuardrailInput = Pick<Guardrail, "name" | "provider" | "mode" | "always_on" | "config">;

export type ProviderMeta = {
  id: string;
  label: string;
  description: string;
  steps: string[];
  default_mode: Mode;
  default_config: GuardrailConfig;
};
export type PatternMeta = {
  id: string;
  label: string;
  group: string;
  regex: string;
  description: string;
  example: string;
};
export type GuardrailMeta = {
  providers: ProviderMeta[];
  modes: Mode[];
  patterns: PatternMeta[];
  pii_entities: { id: string; label: string }[];
};

const jsonHeaders = () => authHeaders({ "Content-Type": "application/json" });

export const fetchGuardrails = (tenantId?: string) => {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/guardrails${q}`).then((r) => parse<{ guardrails: Guardrail[] }>(r)).then((d) => d.guardrails);
};
export const fetchGuardrailMeta = () => apiFetch("/api/guardrails/meta").then((r) => parse<GuardrailMeta>(r));
export const createGuardrail = (g: GuardrailInput, tenantId?: string) =>
  apiFetch(`/api/guardrails${tenantQuery(tenantId)}`, { method: "POST", headers: jsonHeaders(), body: JSON.stringify(g) }).then((r) =>
    parse<Guardrail>(r),
  );
export const updateGuardrail = (id: string, g: GuardrailInput, tenantId?: string) =>
  apiFetch(`/api/guardrails/${id}${tenantQuery(tenantId)}`, { method: "PUT", headers: jsonHeaders(), body: JSON.stringify(g) }).then((r) =>
    parse<Guardrail>(r),
  );
export const deleteGuardrail = (id: string, tenantId?: string) =>
  apiFetch(`/api/guardrails/${id}${tenantQuery(tenantId)}`, { method: "DELETE" }).then((r) => parse<{ deleted: string }>(r));
export const uploadWordsYaml = (content: string) =>
  apiFetch("/api/guardrails/words/upload", {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ content }),
  }).then((r) => parse<{ words: WordEntry[]; count: number }>(r));

export type RunInfo = {
  id: string;
  name: string;
  provider: string;
  mode: Mode;
  applied: boolean;
  enforced: boolean;
  skipped_reason: string | null;
  action: "NONE" | "BLOCKED" | "GUARDRAIL_INTERVENED";
  rule: string | null;
};
export type TestResult = {
  action: "NONE" | "BLOCKED" | "GUARDRAIL_INTERVENED";
  blocked_reason: string | null;
  texts: string[] | null;
  masked_entity_count: Record<string, number>;
  guardrail: { id: string; name: string } | null;
  rule: string | null;
  input_type: string;
  chars: number;
  latency_ms: number;
  results: RunInfo[];
};
export const testGuardrails = (
  guardrails: string[],
  text: string,
  input_type: "request" | "response",
  tenantId?: string,
) => {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/guardrails/test${q}`, {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ guardrails, text, input_type }),
  }).then((r) => parse<TestResult>(r));
};

// ---- Gateway (Portkey + OpenCode) -----------------------------------------------

export type GatewayProvider =
  | "bedrock"
  | "openai"
  | "anthropic"
  | "openrouter"
  | "openai_compatible"
  | "groq";

export type TenantAppKeyMeta = {
  id: string;
  key_prefix: string;
  created_at: string;
  last_used_at: string | null;
};

export type GatewayConfig = {
  tenant_id: string;
  saved: boolean;
  updated_at: string | null;
  provider: GatewayProvider;
  region: string | null;
  upstream_base_url: string | null;
  gateway_public_url: string;
  webhook_internal_url: string;
  default_model: string;
  allowed_models: string[];
  provider_key_env: string | null;
  fallback_provider?: GatewayProvider | null;
  fallback_default_model?: string | null;
  fallback_allowed_models?: string[];
  fallback_provider_key_env?: string | null;
  groq_env_configured?: boolean;
  openrouter_env_configured?: boolean;
  tenant_app_key?: TenantAppKeyMeta | null;
  before_request_enabled: boolean;
  after_request_enabled: boolean;
  deny_on_block: boolean;
  fail_on_error: boolean;
  timeout_ms: number;
  strict_open_ai_compliance: boolean;
};

export type GatewayEnvelope = {
  config: GatewayConfig;
  portkey_config: Record<string, unknown>;
  opencode_snippet: Record<string, unknown>;
};

export type GatewayTestResult = {
  verdict: "ALLOW" | "BLOCK" | "MASK";
  action: string;
  blocked_reason: string | null;
  masked_text: string;
  transformed: boolean;
  latency_ms: number;
  findings: { masked_entity_count: Record<string, number> };
};

export function fetchGatewayConfig(tenantId?: string): Promise<GatewayEnvelope> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/gateway/config${q}`).then((r) => parse<GatewayEnvelope>(r));
}

export function saveGatewayConfig(tenantId: string | undefined, body: Partial<GatewayConfig>): Promise<GatewayEnvelope> {
  const q = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiFetch(`/api/gateway/config${q}`, {
    method: "PUT",
    headers: jsonHeaders(),
    body: JSON.stringify(body),
  }).then((r) => parse<GatewayEnvelope>(r));
}

export function testGatewayWebhook(body: {
  stage: "beforeRequestHook" | "afterRequestHook";
  text: string;
}): Promise<GatewayTestResult> {
  return apiFetch("/api/gateway/test", {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify(body),
  }).then((r) => parse<GatewayTestResult>(r));
}

export function fetchGatewayEvents(tenantId?: string, limit = 25): Promise<{ events: MonitoringEvent[]; total: number }> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (tenantId) q.set("tenant_id", tenantId);
  return apiFetch(`/api/gateway/events?${q}`).then((r) => parse(r));
}

export function patchGuardrailAlwaysOn(
  id: string,
  alwaysOn: boolean,
  tenantId?: string,
): Promise<Guardrail> {
  return apiFetch(`/api/guardrails/${encodeURIComponent(id)}/always-on${tenantQuery(tenantId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({ always_on: alwaysOn }),
  }).then((r) => parse<Guardrail>(r));
}
