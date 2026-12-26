import { useCallback, useEffect, useMemo, useState } from "react";
import {
  fetchFeatures,
  resetFeature,
  toggleFeature,
  type EffectiveFeatureFlag,
  type SessionInfo,
} from "./api";
import { formatCategoryLabel } from "./formatters";
import { useTenantScope } from "./tenantScope";
import { PageShell, Toggle } from "./ui";

const CATEGORY_ORDER = [
  "security",
  "protection",
  "pipeline",
  "owasp",
  "lgpd",
  "integrations",
  "observability",
];

export function BaselineControls({ session: _session }: { session: SessionInfo }) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const [features, setFeatures] = useState<EffectiveFeatureFlag[]>([]);
  const [activeProfile, setActiveProfile] = useState("—");
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await fetchFeatures(scopeTenant);
      setFeatures(data.features);
      setActiveProfile(data.active_profile);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load baseline controls");
    }
  }, [scopeTenant]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 15_000);
    return () => window.clearInterval(id);
  }, [load]);

  const grouped = useMemo(() => {
    const map = new Map<string, EffectiveFeatureFlag[]>();
    for (const f of features) {
      const cat = f.category || "other";
      if (!map.has(cat)) map.set(cat, []);
      map.get(cat)!.push(f);
    }
    const keys = [...map.keys()].sort(
      (a, b) => (CATEGORY_ORDER.indexOf(a) + 99) % 100 - ((CATEGORY_ORDER.indexOf(b) + 99) % 100),
    );
    return keys.map((k) => ({ category: k, items: map.get(k)!.sort((x, y) => x.name.localeCompare(y.name)) }));
  }, [features]);

  async function onToggle(f: EffectiveFeatureFlag, next: boolean) {
    setBusyId(f.id);
    try {
      const res = await toggleFeature(f.id, next, scopeTenant);
      setFeatures((prev) => prev.map((row) => (row.id === f.id ? { ...row, ...res.feature } : row)));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update control");
    } finally {
      setBusyId(null);
    }
  }

  async function onReset(f: EffectiveFeatureFlag) {
    setBusyId(f.id);
    try {
      const res = await resetFeature(f.id, scopeTenant);
      setFeatures((prev) => prev.map((row) => (row.id === f.id ? { ...row, ...res.feature } : row)));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reset control");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <PageShell
      title="Baseline controls"
      subtitle={
        <>
          Per-tenant toggles for the guardrails pipeline. Values marked as customized differ from the global default.
          Profile: <b>{activeProfile}</b>
          {isPlatform ? " (global profile; change via platform admin API)" : ""}.
        </>
      }
    >
      {error ? <div className="alert alert-error">{error}</div> : null}

      {grouped.length === 0 && !error ? <p className="hint">Loading controls…</p> : null}

      {grouped.map(({ category, items }) => (
        <section key={category} className="card card-pad" style={{ marginBottom: 0 }}>
          <h2 className="text-sm font-semibold text-slate-900 mb-3">{formatCategoryLabel(category)}</h2>
          <ul className="m-0 p-0 list-none flex flex-col">
            {items.map((f) => (
              <li
                key={f.id}
                className="py-3 flex items-center justify-between gap-6 border-t border-slate-100 first:border-t-0 first:pt-0 last:pb-0"
              >
                <div className="flex-1 min-w-0">
                  <div className="row gap-2 flex-wrap">
                    <strong>{f.name}</strong>
                    {f.overridden ? (
                      <span className="tag tag-amber" title={`Global default: ${f.default_enabled ? "on" : "off"}`}>
                        customized
                      </span>
                    ) : null}
                  </div>
                  <p className="hint mt-1 mb-0">{f.description}</p>
                  {f.overridden ? (
                    <p className="hint mt-1 mb-0">Default: {f.default_enabled ? "on" : "off"}</p>
                  ) : null}
                </div>
                <div className="row gap-2 items-center shrink-0">
                  {f.overridden ? (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      disabled={busyId === f.id}
                      onClick={() => void onReset(f)}
                    >
                      Reset to default
                    </button>
                  ) : null}
                  <Toggle
                    on={f.enabled}
                    label={`${f.name} ${f.enabled ? "on" : "off"}`}
                    disabled={busyId === f.id}
                    onChange={(v) => void onToggle(f, v)}
                  />
                </div>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </PageShell>
  );
}