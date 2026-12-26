import { useEffect, useState } from "react";
import {
  fetchCajuEngineMeta,
  fetchEnginesStatus,
  fetchFeatures,
  resetFeature,
  toggleFeature,
  type CajuEngineMeta,
  type EffectiveFeatureFlag,
  type GuardrailMeta,
} from "../api";
import { useTenantScope } from "../tenantScope";
import { PageShell, Toggle } from "../ui";

const FLAG_GROUPS = [
  { title: "Data protection", ids: ["pii_detection", "pii_masking", "brazilian_recognizers"] },
  { title: "Security", ids: ["prompt_injection", "secrets_detection"] },
  { title: "Pipeline", ids: ["pre_call_enforcement", "post_call_enforcement", "output_handling"] },
];

function onFailBadge(label: string) {
  const upper = label.toUpperCase();
  let cls = "tag";
  if (upper.includes("BLOCK")) cls = "tag tag-red";
  else if (upper.includes("MASK") || upper.includes("INTERVEN")) cls = "tag tag-amber";
  else if (upper.includes("LOG")) cls = "tag tag-blue";
  return <span className={cls}>{label}</span>;
}

export function EngineCaju({ meta, onMetaNeeded }: { meta: GuardrailMeta | null; onMetaNeeded: () => void }) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const [info, setInfo] = useState<CajuEngineMeta | null>(null);
  const [nativeBadge, setNativeBadge] = useState<string | null>(null);
  const [flags, setFlags] = useState<EffectiveFeatureFlag[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!meta) onMetaNeeded();
    Promise.all([fetchCajuEngineMeta(scopeTenant), fetchFeatures(scopeTenant), fetchEnginesStatus(scopeTenant)])
      .then(([caju, feats, status]) => {
        setInfo(caju);
        setFlags(feats.features);
        setNativeBadge(status.engines.find((e) => e.provider === "caju_native")?.badge ?? null);
        setError(null);
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, [meta, onMetaNeeded, scopeTenant]);

  async function onToggle(f: EffectiveFeatureFlag, next: boolean) {
    setBusyId(f.id);
    try {
      const res = await toggleFeature(f.id, next, scopeTenant);
      setFlags((prev) => prev.map((row) => (row.id === f.id ? { ...row, ...res.feature } : row)));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function onReset(f: EffectiveFeatureFlag) {
    setBusyId(f.id);
    try {
      const res = await resetFeature(f.id, scopeTenant);
      setFlags((prev) => prev.map((row) => (row.id === f.id ? { ...row, ...res.feature } : row)));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <PageShell
      title="Caju AI (Native)"
      subtitle={
        <>
          Local PT-BR/LGPD detectors, CPF/CNPJ checksum validation, prompt injection, secrets, and baseline engine.scan
          — always executed <b>before</b> NeMo and Guardrails AI.
        </>
      }
    >
      {error ? <div className="alert alert-error">{error}</div> : null}
      {nativeBadge ? (
        <div className="mb-3">
          <span className="tag tag-blue">{nativeBadge}</span>
        </div>
      ) : null}

      <div className="callout">
        Active profile: <b>{info?.active_profile ?? "—"}</b>. Configure managed Caju guardrails from the main Guardrails
        page. Use the toggles below for per-tenant baseline behavior.
      </div>

      <div className="card card-pad">
        <h2 className="text-sm font-semibold text-slate-900 mb-3">Managed detectors</h2>
        <ul className="hint m-0 pl-5">
          {(info?.managed_detectors ?? []).map((d) => (
            <li key={d.id}>
              <span className="mono">{d.id}</span> — {d.label}
            </li>
          ))}
        </ul>
        <h3 className="text-sm font-semibold text-slate-900 mb-3 mt-4">On-fail actions</h3>
        <div className="flex flex-wrap gap-2">
          {(info?.on_fail_actions ?? []).map((a) => (
            <span key={a.id}>{onFailBadge(a.label)}</span>
          ))}
        </div>
      </div>

      {FLAG_GROUPS.map((group) => (
        <section key={group.title} className="card card-pad">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">{group.title}</h2>
          {group.ids.map((id) => {
            const f = flags.find((row) => row.id === id);
            if (!f) return null;
            return (
              <div
                key={f.id}
                className="py-3 flex items-center justify-between gap-6 border-t border-slate-100 first:border-t-0 first:pt-0 last:pb-0"
              >
                <div>
                  <b>{f.name}</b>
                  <p className="hint mt-1 mb-0">{f.description}</p>
                  {f.overridden ? <p className="hint mt-1 mb-0">Overridden · default {f.default_enabled ? "on" : "off"}</p> : null}
                </div>
                <div className="row gap-2 shrink-0">
                  {f.overridden ? (
                    <button type="button" className="btn btn-ghost" disabled={busyId === f.id} onClick={() => void onReset(f)}>
                      Reset
                    </button>
                  ) : null}
                  <Toggle on={f.enabled} disabled={busyId === f.id} onChange={(v) => void onToggle(f, v)} label={f.name} />
                </div>
              </div>
            );
          })}
        </section>
      ))}
    </PageShell>
  );
}