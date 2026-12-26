import { useCallback, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  deleteGuardrail,
  fetchGuardrails,
  fetchEnginesStatus,
  fetchFeatures,
  resetFeature,
  toggleFeature,
  type EffectiveFeatureFlag,
  type Guardrail,
  type GuardrailMeta,
} from "../api";
import { useTenantScope } from "../tenantScope";
import { EmptyState } from "../EmptyState";
import { GuardrailWizard } from "../GuardrailWizard";
import { actionSummary } from "../GuardrailsPage";
import { Icon, ModeTag, PageShell, Toggle, fmtDate } from "../ui";

export function EnginePageShared({
  title,
  subtitle,
  featureId,
  providerId,
  meta,
  onMetaNeeded,
  callout,
}: {
  title: string;
  subtitle: string;
  featureId: string;
  providerId: string;
  meta: GuardrailMeta | null;
  onMetaNeeded: () => void;
  callout?: React.ReactNode;
}) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const [items, setItems] = useState<Guardrail[]>([]);
  const [feature, setFeature] = useState<EffectiveFeatureFlag | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [wizard, setWizard] = useState<{ open: boolean; editing: Guardrail | null }>({ open: false, editing: null });
  const [toDelete, setToDelete] = useState<Guardrail | null>(null);
  const [busyFeature, setBusyFeature] = useState(false);
  const [statusBadge, setStatusBadge] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      const [all, feats, status] = await Promise.all([
        fetchGuardrails(scopeTenant),
        fetchFeatures(scopeTenant),
        fetchEnginesStatus(scopeTenant),
      ]);
      setItems(all.filter((g) => g.provider === providerId));
      setFeature(feats.features.find((f) => f.id === featureId) ?? null);
      const match = status.engines.find((e) => e.provider === providerId);
      setStatusBadge(match?.badge ?? null);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [featureId, providerId, scopeTenant]);

  useEffect(() => {
    if (!meta) onMetaNeeded();
    void reload();
  }, [reload, meta, onMetaNeeded]);

  async function onToggleIntegration(enabled: boolean) {
    if (!feature) return;
    setBusyFeature(true);
    try {
      const res = await toggleFeature(feature.id, enabled, scopeTenant);
      setFeature({ ...feature, ...res.feature });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyFeature(false);
    }
  }

  async function onResetIntegration() {
    if (!feature) return;
    setBusyFeature(true);
    try {
      const res = await resetFeature(feature.id, scopeTenant);
      setFeature({ ...feature, ...res.feature });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyFeature(false);
    }
  }

  async function confirmDelete() {
    if (!toDelete) return;
    try {
      await deleteGuardrail(toDelete.id, scopeTenant);
      setToDelete(null);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  const filteredMeta: GuardrailMeta | null = meta
    ? { ...meta, providers: meta.providers.filter((p) => p.id === providerId) }
    : null;

  return (
    <PageShell
      title={title}
      subtitle={subtitle}
      actions={
        <button
          type="button"
          className="btn btn-primary"
          disabled={!filteredMeta}
          onClick={() => setWizard({ open: true, editing: null })}
        >
          <Icon name="plus" size={16} /> Add configuration
        </button>
      }
    >
      {callout ? <div className="callout">{callout}</div> : null}
      {statusBadge ? (
        <div className="mb-3">
          <span className="tag tag-blue">{statusBadge}</span>
        </div>
      ) : null}

      {feature ? (
        <section className="card card-pad">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 mb-1">Tenant integration</h2>
              <p className="hint m-0">{feature.description}</p>
              {feature.overridden ? (
                <p className="hint mt-1 mb-0">
                  Overridden · default is <b>{feature.default_enabled ? "on" : "off"}</b>
                </p>
              ) : null}
            </div>
            <Toggle on={feature.enabled} disabled={busyFeature} onChange={onToggleIntegration} label="Enable integration" />
          </div>
          {feature.overridden ? (
            <button type="button" className="btn btn-ghost mt-3" disabled={busyFeature} onClick={() => void onResetIntegration()}>
              Reset to default
            </button>
          ) : null}
        </section>
      ) : null}

      {error ? <div className="alert alert-error">{error}</div> : null}

      <div className="card">
        <div className="card-pad pb-0">
          <h2 className="text-sm font-semibold text-slate-900 mb-3">Configurations</h2>
        </div>
        {items.length === 0 ? (
          <EmptyState
            title="No configurations yet"
            subtitle={`Create a ${title} guardrail to attach this engine to your pipeline.`}
            action={
              <button
                type="button"
                className="btn btn-primary"
                disabled={!filteredMeta}
                onClick={() => setWizard({ open: true, editing: null })}
              >
                <Icon name="plus" size={16} /> Add configuration
              </button>
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Mode</th>
                  <th>Rules</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {items.map((g) => (
                  <tr key={g.id}>
                    <td>
                      <b>{g.name}</b>
                    </td>
                    <td>
                      <ModeTag mode={g.mode} />
                    </td>
                    <td className="hint">{actionSummary(g)}</td>
                    <td className="hint">{fmtDate(g.updated_at)}</td>
                    <td className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
                      <button type="button" className="btn btn-ghost" onClick={() => setWizard({ open: true, editing: g })}>
                        Edit
                      </button>
                      <button type="button" className="btn btn-ghost" onClick={() => setToDelete(g)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {wizard.open && filteredMeta ? (
        <GuardrailWizard
          meta={filteredMeta}
          initial={wizard.editing}
          defaultProvider={providerId}
          onClose={() => setWizard({ open: false, editing: null })}
          onSaved={() => {
            setWizard({ open: false, editing: null });
            void reload();
          }}
        />
      ) : null}

      {toDelete ? (
        <DeleteConfirm name={toDelete.name} onCancel={() => setToDelete(null)} onConfirm={() => void confirmDelete()} />
      ) : null}
    </PageShell>
  );
}

function DeleteConfirm({
  name,
  onCancel,
  onConfirm,
}: {
  name: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return createPortal(
    <div className="overlay top" role="dialog" aria-modal="true" aria-label="Delete guardrail?">
      <div className="modal sm">
        <div className="modal-head">
          <h2>Delete guardrail?</h2>
        </div>
        <div className="modal-body">
          Remove <b>{name}</b> permanently. Calls that reference this guardrail will fail.
        </div>
        <div className="modal-foot">
          <span />
          <div className="right">
            <button type="button" className="btn" onClick={onCancel}>
              Cancel
            </button>
            <button type="button" className="btn btn-danger" onClick={onConfirm}>
              Delete
            </button>
          </div>
        </div>
      </div>
    </div>,
    document.body,
  );
}