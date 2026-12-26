import { useCallback, useEffect, useState } from "react";
import {
  fetchEnginesStatus,
  fetchFeatures,
  fetchGuardrails,
  fetchPlatformManagedEngine,
  updatePlatformManagedEngine,
  type EffectiveFeatureFlag,
  type Guardrail,
  type GuardrailMeta,
  type PlatformManagedEngineState,
} from "../api";
import { useTenantScope } from "../tenantScope";
import { Icon, PageShell, Toggle } from "../ui";

export function PlatformManagedEnginePage({
  title,
  subtitle,
  featureId,
  providerId,
  meta,
  onMetaNeeded,
  docsNote,
}: {
  title: string;
  subtitle: string;
  featureId: string;
  providerId: "nemo_guardrails" | "guardrails_ai";
  meta: GuardrailMeta | null;
  onMetaNeeded: () => void;
  docsNote: React.ReactNode;
}) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const [platform, setPlatform] = useState<PlatformManagedEngineState | null>(null);
  const [feature, setFeature] = useState<EffectiveFeatureFlag | null>(null);
  const [customRows, setCustomRows] = useState<Guardrail[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [overrideUrl, setOverrideUrl] = useState("");

  const reload = useCallback(async () => {
    try {
      const [pm, feats, all, status] = await Promise.all([
        fetchPlatformManagedEngine(providerId, scopeTenant),
        fetchFeatures(scopeTenant),
        fetchGuardrails(scopeTenant),
        fetchEnginesStatus(scopeTenant),
      ]);
      const statusRow = status.engines.find((e) => e.provider === providerId);
      setPlatform({
        ...pm,
        connection_badge: statusRow?.badge === "Connected" ? "Connected" : pm.connection_badge,
      });
      setOverrideUrl(pm.endpoint_url_override ?? "");
      setFeature(feats.features.find((f) => f.id === featureId) ?? null);
      setCustomRows(
        all.filter(
          (g) => g.provider === providerId && !(g.config as Record<string, unknown>).platform_managed,
        ),
      );
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [featureId, providerId, scopeTenant]);

  useEffect(() => {
    if (!meta) onMetaNeeded();
    void reload();
  }, [reload, meta, onMetaNeeded]);

  async function onEnableToggle(enabled: boolean) {
    setBusy(true);
    try {
      await updatePlatformManagedEngine(providerId, { enabled }, scopeTenant);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveOverride() {
    if (!platform) return;
    setBusy(true);
    try {
      await updatePlatformManagedEngine(
        providerId,
        { enabled: platform.enabled, endpoint_url: overrideUrl },
        scopeTenant,
      );
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const badgeTone =
    platform?.connection_badge === "Connected"
      ? "text-emerald-800 bg-emerald-100"
      : "text-slate-700 bg-slate-100";

  return (
    <PageShell title={title} subtitle={subtitle}>
      <div className="callout">{docsNote}</div>

      {feature && !feature.enabled ? (
        <div className="alert alert-warning mb-3">
          The <b>{featureId}</b> product flag is off for this tenant. Platform-managed settings are saved but the
          pipeline will skip this engine until the flag is enabled.
        </div>
      ) : null}

      {error ? <div className="alert alert-error">{error}</div> : null}

      <section className="card card-pad">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-1">Platform-managed service</h2>
            <p className="hint m-0">
              Endpoint URLs are resolved from server environment variables. You do not need to enter internal container
              addresses.
            </p>
            {platform?.resolved_endpoint_url ? (
              <p className="hint mt-2 mb-0 mono text-xs">{platform.resolved_endpoint_url}</p>
            ) : null}
          </div>
          <span
            className={`inline-flex items-center rounded-full px-2.5 py-1 text-xs font-semibold ${badgeTone}`}
            role="status"
          >
            {platform?.connection_badge ?? "Not Deployed"}
          </span>
        </div>

        <div className="flex items-center justify-between gap-4 mt-4 pt-4 border-t border-slate-100">
          <div>
            <p className="text-sm font-medium text-slate-900 m-0">Enable for this tenant</p>
            <p className="hint m-0">Turn the integration on or off without configuring URLs.</p>
          </div>
          <Toggle
            on={platform?.enabled ?? false}
            disabled={busy || !platform}
            onChange={(v) => void onEnableToggle(v)}
            label="Enable for this tenant"
          />
        </div>

        <div className="mt-4">
          <button
            type="button"
            className="btn btn-ghost text-sm"
            onClick={() => setAdvancedOpen((o) => !o)}
            aria-expanded={advancedOpen}
          >
            <Icon name="chevron" size={16} />
            Advanced settings
          </button>
          {advancedOpen ? (
            <div className="mt-3 pl-1">
              <label className="block text-sm font-medium text-slate-800 mb-1">
                Custom Endpoint URL (optional override)
              </label>
              <input
                className="input w-full max-w-xl"
                placeholder="Leave empty to use platform default"
                value={overrideUrl}
                onChange={(e) => setOverrideUrl(e.target.value)}
                disabled={busy}
              />
              <button
                type="button"
                className="btn btn-primary mt-2"
                disabled={busy}
                onClick={() => void saveOverride()}
              >
                Save override
              </button>
            </div>
          ) : null}
        </div>
      </section>

      {customRows.length > 0 ? (
        <section className="card card-pad mt-4">
          <h2 className="text-sm font-semibold text-slate-900 mb-2">Additional custom configurations</h2>
          <p className="hint m-0 mb-3">
            Legacy or custom guardrails for this engine (outside the platform-managed default).
          </p>
          <ul className="m-0 pl-4 text-sm text-slate-700">
            {customRows.map((g) => (
              <li key={g.id}>
                <b>{g.name}</b> · <span className="hint">{g.mode}</span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </PageShell>
  );
}