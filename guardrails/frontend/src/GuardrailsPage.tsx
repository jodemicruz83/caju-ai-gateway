import { useCallback, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  deleteGuardrail,
  downloadGuardrailsExport,
  fetchGuardrails,
  patchGuardrailAlwaysOn,
  type Guardrail,
  type GuardrailMeta,
} from "./api";
import { GuardrailWizard } from "./GuardrailWizard";
import { Playground } from "./Playground";
import { EmptyState } from "./EmptyState";
import { useTenantScope } from "./tenantScope";
import { Icon, ModeTag, PageShell, Toggle, UnderlineTabs, fmtDate } from "./ui";

function rulesSummary(g: Guardrail): string {
  const c = g.config;
  if (g.provider === "caju_content_filter") {
    const p = c.patterns ?? [];
    const w = c.words ?? [];
    return `${p.length} pattern(s), ${w.length} word(s)`;
  }
  if (g.provider === "caju_pii") {
    const e = c.entities ?? [];
    return `${e.length} entity(ies): ${e.map((x) => x.entity).join(", ")}`;
  }
  if (g.provider === "caju_secrets") return c.action === "BLOCK" ? "Block secrets" : "Mask secrets";
  if (g.provider === "caju_output_validation") return `HTML: ${c.html_action ?? "sanitize"}; SQL: ${c.sql_action ?? "block"}`;
  if (g.provider === "caju_limits") {
    const chars = c.max_chars ?? "default";
    const rpm = c.requests_per_minute ?? "default";
    return `${chars} characters; ${rpm} req/min`;
  }
  if (g.provider === "caju_prompt_injection") return "Prompt injection & jailbreak (built-in rules)";
  if (g.provider === "nemo_guardrails") {
    return `${c.config_id ?? "—"} · ${c.api_mode ?? "checks_api"}`;
  }
  if (g.provider === "guardrails_ai") {
    return `${c.guard_name ?? "—"} · on_fail=${c.on_fail ?? "exception"}`;
  }
  return "Detector rules";
}

export function actionSummary(g: Guardrail): string {
  if (g.provider === "caju_secrets") return g.config.action === "BLOCK" ? "Block" : "Mask";
  if (g.provider === "caju_output_validation") return g.config.html_action === "block" ? "Block" : "Sanitize";
  if (g.provider === "caju_limits") return "Block (429)";
  const actions = new Set<string>();
  for (const p of g.config.patterns ?? []) actions.add(p.action);
  for (const w of g.config.words ?? []) actions.add(w.action);
  for (const e of g.config.entities ?? []) actions.add(e.action);
  if (g.provider === "caju_prompt_injection" || g.provider === "caju_harmful_content") return "Block";
  if (actions.size === 0) return "—";
  return [...actions].map((a) => (a === "BLOCK" ? "Block" : "Mask")).join(" / ");
}

export function GuardrailsPage({ meta, onMetaNeeded }: { meta: GuardrailMeta | null; onMetaNeeded: () => void }) {
  const { tenantId, isPlatform } = useTenantScope();
  const scopeTenant = isPlatform ? tenantId : undefined;
  const [tab, setTab] = useState<"lista" | "playground">("lista");
  const [items, setItems] = useState<Guardrail[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [wizard, setWizard] = useState<{ open: boolean; editing: Guardrail | null }>({ open: false, editing: null });
  const [toDelete, setToDelete] = useState<Guardrail | null>(null);
  const [search, setSearch] = useState("");
  const [providerFilter, setProviderFilter] = useState<"all" | "caju" | "nemo" | "guardrails_ai">("all");
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setItems(await fetchGuardrails(scopeTenant));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoaded(true);
    }
  }, [scopeTenant]);

  useEffect(() => {
    void reload();
    if (!meta) onMetaNeeded();
  }, [reload, meta, onMetaNeeded]);

  const providerLabel = (id: string) => meta?.providers.find((p) => p.id === id)?.label ?? id;
  const matchesProvider = (g: Guardrail) => {
    if (providerFilter === "all") return true;
    if (providerFilter === "caju") return g.provider.startsWith("caju_");
    if (providerFilter === "nemo") return g.provider === "nemo_guardrails";
    return g.provider === "guardrails_ai";
  };
  const needle = search.trim().toLowerCase();
  const shown = items.filter((g) => {
    if (!matchesProvider(g)) return false;
    const label = providerLabel(g.provider);
    return `${g.name} ${g.id} ${g.provider} ${label}`.toLowerCase().includes(needle);
  });

  async function onAlwaysOnChange(g: Guardrail, enabled: boolean) {
    setTogglingId(g.id);
    try {
      const updated = await patchGuardrailAlwaysOn(g.id, enabled, scopeTenant);
      setItems((prev) => prev.map((row) => (row.id === g.id ? { ...row, always_on: updated.always_on } : row)));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setTogglingId(null);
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

  return (
    <PageShell
      title="Guardrails"
      subtitle={
        <>
          All Caju native detectors, NeMo, and Guardrails AI presets for this tenant. Reference guardrails by
          name in <span className="mono">/v1/guardrail</span>. Toggle <b>Always on</b> to apply a rule on every call.
        </>
      }
      actions={
        <>
          <button
            type="button"
            className="btn"
            onClick={() => {
              void downloadGuardrailsExport(scopeTenant).catch((e) =>
                setError(e instanceof Error ? e.message : String(e)),
              );
            }}
          >
            <Icon name="download" size={15} /> Export YAML
          </button>
          <button type="button" className="btn btn-primary" disabled={!meta} onClick={() => setWizard({ open: true, editing: null })}>
            <Icon name="plus" size={15} /> Add guardrail
          </button>
        </>
      }
    >
      <UnderlineTabs
        value={tab}
        tabs={[
          { id: "lista", label: "Guardrails" },
          { id: "playground", label: "Test playground" },
        ]}
        onChange={setTab}
      />

      {error ? <div className="alert alert-error" style={{ marginBottom: 14 }}>{error}</div> : null}

      {tab === "lista" ? (
        <>
          {loaded && items.length === 0 ? (
            <div className="card">
              <EmptyState
                title="No guardrails yet"
                subtitle='Click "Add guardrail" to create your first detector configuration.'
                action={
                  <button type="button" className="btn btn-primary" disabled={!meta} onClick={() => setWizard({ open: true, editing: null })}>
                    <Icon name="plus" size={15} /> Add guardrail
                  </button>
                }
              />
            </div>
          ) : (
            <>
          {items.length > 0 ? (
            <div className="row flex-wrap" style={{ marginBottom: 12, gap: 10 }}>
              <div style={{ position: "relative", width: 300, flex: "1 1 220px" }}>
                <input
                  className="input"
                  placeholder="Search by name, ID, or provider…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  style={{ paddingLeft: 34 }}
                />
                <span style={{ position: "absolute", left: 10, top: 10, color: "var(--muted)" }}>
                  <Icon name="search" size={16} />
                </span>
              </div>
              <select
                className="input"
                style={{ width: "auto", minWidth: 160 }}
                value={providerFilter}
                onChange={(e) => setProviderFilter(e.target.value as typeof providerFilter)}
                aria-label="Filter by engine"
              >
                <option value="all">All engines</option>
                <option value="caju">Caju native</option>
                <option value="nemo">NVIDIA NeMo</option>
                <option value="guardrails_ai">Guardrails AI</option>
              </select>
              <span className="hint">{shown.length} shown · {items.length} total</span>
            </div>
          ) : null}
          <div className="card table-wrap">
            <table className="table" style={{ minWidth: 1100 }}>
              <thead>
                <tr>
                  <th>Guardrail ID</th><th>Name</th><th>Provider</th><th>Mode</th><th>Action</th><th>Always on</th>
                  <th>Created</th><th>Updated</th><th style={{ width: 90 }} />
                </tr>
              </thead>
              <tbody>
                {!loaded ? (
                  <tr><td colSpan={9}><div className="empty">Loading…</div></td></tr>
                ) : shown.length === 0 ? (
                  <tr><td colSpan={9}>
                    <div className="empty">No guardrails match your search</div>
                  </td></tr>
                ) : shown.map((g) => (
                  <tr key={g.id}>
                    <td><button type="button" className="id-chip" title="Copy ID" onClick={() => void navigator.clipboard?.writeText(g.id)}>{g.id}</button></td>
                    <td>
                      <button type="button" className="link-btn" onClick={() => setWizard({ open: true, editing: g })}>{g.name}</button>
                      <div className="hint">{rulesSummary(g)}</div>
                    </td>
                    <td>{providerLabel(g.provider)}</td>
                    <td><ModeTag mode={g.mode} /></td>
                    <td>{actionSummary(g)}</td>
                    <td>
                      <Toggle
                        on={g.always_on}
                        disabled={togglingId === g.id}
                        onChange={(v) => void onAlwaysOnChange(g, v)}
                        label={`Always on for ${g.name}`}
                      />
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>{fmtDate(g.created_at)}</td>
                    <td style={{ whiteSpace: "nowrap" }}>{fmtDate(g.updated_at)}</td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button type="button" className="icon-btn" aria-label={`Edit ${g.name}`} onClick={() => setWizard({ open: true, editing: g })}><Icon name="edit" size={16} /></button>
                      <button type="button" className="icon-btn danger" aria-label={`Delete ${g.name}`} onClick={() => setToDelete(g)}><Icon name="trash" size={16} /></button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
            </>
          )}
        </>
      ) : (
        <Playground items={items} meta={meta} tenantId={scopeTenant} />
      )}

      {wizard.open && meta ? (
        <GuardrailWizard meta={meta} initial={wizard.editing} onClose={() => setWizard({ open: false, editing: null })}
          onSaved={() => { setWizard({ open: false, editing: null }); setTab("lista"); void reload(); }} />
      ) : null}

      {toDelete ? (
        createPortal(<div className="overlay top" role="dialog" aria-modal="true">
          <div className="modal sm">
            <div className="modal-head"><h2>Delete guardrail</h2></div>
            <div className="modal-body">Delete <b>{toDelete.name}</b>? Calls that request this guardrail by name will receive an error.</div>
            <div className="modal-foot">
              <span />
              <div className="right">
                <button type="button" className="btn" onClick={() => setToDelete(null)}>Cancel</button>
                <button type="button" className="btn btn-danger" onClick={() => void confirmDelete()}>Delete</button>
              </div>
            </div>
          </div>
        </div>, document.body)
      ) : null}
    </PageShell>
  );
}