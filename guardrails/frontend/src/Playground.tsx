import { useEffect, useMemo, useState } from "react";
import { testGuardrails, type Guardrail, type GuardrailMeta, type TestResult } from "./api";
import { Icon, ModeTag } from "./ui";

type Turn = { id: number; input: string; inputType: "request" | "response"; selected: string[]; result?: TestResult; error?: string; pending: boolean };

export function Playground({
  items,
  meta,
  tenantId,
}: {
  items: Guardrail[];
  meta: GuardrailMeta | null;
  tenantId?: string;
}) {
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [text, setText] = useState("");
  const [inputType, setInputType] = useState<"request" | "response">("request");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    try {
      const raw = sessionStorage.getItem("caju_owasp_playground_prefill");
      if (!raw) return;
      sessionStorage.removeItem("caju_owasp_playground_prefill");
      const parsed = JSON.parse(raw) as { text?: string; inputType?: "request" | "response" };
      if (parsed.text) setText(parsed.text);
      if (parsed.inputType) setInputType(parsed.inputType);
    } catch {
      /* ignore */
    }
  }, []);

  const providerLabel = (id: string) => meta?.providers.find((p) => p.id === id)?.label ?? id;
  const shown = useMemo(
    () => items.filter((g) => `${g.name} ${providerLabel(g.provider)}`.toLowerCase().includes(search.trim().toLowerCase())),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [items, search, meta],
  );
  const chosen = items.filter((g) => selected.includes(g.id));

  async function run() {
    if (busy || selected.length === 0 || !text.trim()) return;
    const id = Date.now();
    const turn: Turn = { id, input: text, inputType, selected: chosen.map((g) => g.name), pending: true };
    setTurns((t) => [...t, turn]);
    setText("");
    setBusy(true);
    try {
      const result = await testGuardrails(selected, turn.input, turn.inputType, tenantId);
      setTurns((t) => t.map((x) => (x.id === id ? { ...x, result, pending: false } : x)));
    } catch (e) {
      setTurns((t) => t.map((x) => (x.id === id ? { ...x, error: e instanceof Error ? e.message : String(e), pending: false } : x)));
    } finally {
      setBusy(false);
    }
  }

  function toggle(id: string) {
    setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  }

  return (
    <div className="pg">
      <section className="card">
        <div style={{ padding: "14px 14px 0" }}>
          <h3 className="section-title">Guardrails</h3>
          <p className="hint" style={{ margin: "2px 0 10px" }}>Select one or more guardrails to test.</p>
          <div style={{ position: "relative" }}>
            <input className="input" placeholder="Search guardrails…" value={search} onChange={(e) => setSearch(e.target.value)} style={{ paddingLeft: 34 }} />
            <span style={{ position: "absolute", left: 10, top: 10, color: "var(--muted)" }}><Icon name="search" size={16} /></span>
          </div>
        </div>
        <div className="pg-list">
          {shown.length === 0 ? <div className="empty" style={{ padding: 24 }}>No guardrails found</div> : null}
          {shown.map((g) => {
            const on = selected.includes(g.id);
            return (
              <button key={g.id} type="button" className={`pg-card ${on ? "sel" : ""}`} onClick={() => toggle(g.id)} aria-pressed={on}>
                <input type="checkbox" className="check" checked={on} readOnly tabIndex={-1} style={{ marginTop: 3 }} />
                <span style={{ flex: 1, minWidth: 0 }}>
                  <b style={{ display: "block" }}>{g.name}</b>
                  <span className="hint">{providerLabel(g.provider)}</span>
                  <span style={{ display: "flex", gap: 6, marginTop: 6 }}>
                    <ModeTag mode={g.mode} />
                    {g.always_on ? <span className="tag">Always on</span> : null}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="card" style={{ padding: 18 }}>
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
          <h3 className="section-title">Test playground</h3>
          <div className="seg" role="group" aria-label="Input type">
            <button type="button" className={inputType === "request" ? "on" : ""} onClick={() => setInputType("request")}>Input</button>
            <button type="button" className={inputType === "response" ? "on" : ""} onClick={() => setInputType("response")}>Model output</button>
          </div>
        </div>
        <div className="row" style={{ minHeight: 26, marginBottom: 10 }}>
          {chosen.length === 0 ? <span className="hint">No guardrail selected</span> : chosen.map((g) => (
            <span key={g.id} className="tag tag-primary">{g.name}<button type="button" aria-label={`Remove ${g.name}`} onClick={() => toggle(g.id)}>×</button></span>
          ))}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12, marginBottom: 14 }} aria-live="polite">
          {turns.map((t) => <ResultCard key={t.id} turn={t} />)}
        </div>

        <textarea className="textarea" rows={4} placeholder="Enter text to test. Press Enter to send, Shift+Enter for a new line." value={text}
          aria-label="Text to test"
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void run(); } }} />
        <button type="button" className="btn btn-primary btn-block" style={{ marginTop: 10 }} disabled={busy || selected.length === 0 || !text.trim()} onClick={() => void run()}>
          {busy
            ? "Testing…"
            : selected.length === 0
              ? "Select a guardrail to test"
              : selected.length === 1
                ? "Test 1 guardrail"
                : `Test ${selected.length} guardrails`}
        </button>
      </section>
    </div>
  );
}

function ResultCard({ turn }: { turn: Turn }) {
  const r = turn.result;
  const kind = !r ? "" : r.action === "BLOCKED" ? "result-block" : r.action === "GUARDRAIL_INTERVENED" ? "result-mask" : "result-ok";
  const detected = r ? r.results.filter((x) => x.applied && x.action !== "NONE") : [];
  const output = r?.texts ? r.texts.join("\n") : "";
  const typeLabel = turn.inputType === "request" ? "input" : "model output";
  return (
    <div style={{ display: "grid", gap: 8 }}>
      <div className="result" style={{ background: "#fff", borderColor: "var(--line)" }}>
        <h4 style={{ color: "var(--muted)" }}>Input <span className="tag">{typeLabel}</span> {turn.selected.map((n) => <span key={n} className="tag tag-primary">{n}</span>)}</h4>
        <div className="out">{turn.input}</div>
      </div>
      {turn.pending ? <div className="result" style={{ borderColor: "var(--line)" }}>Testing…</div> : null}
      {turn.error ? <div className="result result-block"><h4><Icon name="alert" size={16} /> Error</h4><div>{turn.error}</div></div> : null}
      {r ? (
        <div className={`result ${kind}`}>
          <h4 style={{ color: r.action === "BLOCKED" ? "var(--cashew)" : r.action === "GUARDRAIL_INTERVENED" ? "var(--warn)" : "var(--ok)" }}>
            <Icon name={r.action === "BLOCKED" ? "alert" : "check"} size={16} />
            {r.action === "BLOCKED" ? "Blocked" : r.action === "GUARDRAIL_INTERVENED" ? "Allowed with masking" : "Allowed"}
          </h4>
          <div className="row" style={{ marginBottom: 8, gap: 6 }}>
            <span className="hint">Detected:</span>
            {detected.length === 0 ? <span className="tag">none</span> : detected.map((d) => (
              <span key={d.id} className={`tag ${d.action === "BLOCKED" ? "tag-red" : "tag-amber"}`}>
                {d.name}{d.rule ? ` · ${d.rule}` : ""}{!d.enforced ? " · log only" : ""}
              </span>
            ))}
            {r.results.filter((x) => !x.applied).map((d) => <span key={d.id} className="tag" title={d.skipped_reason ?? ""}>{d.name} · not applied</span>)}
          </div>
          {r.action === "BLOCKED" ? (
            <pre className="mono">{JSON.stringify({ action: r.action, blocked_reason: r.blocked_reason, guardrail: r.guardrail?.name ?? null, rule: r.rule, masked_entity_count: r.masked_entity_count }, null, 2)}</pre>
          ) : (
            <div className="out">{output}</div>
          )}
          <div className="meta">
            <span>Action: <b>{r.action}</b></span>
            {r.action !== "BLOCKED" ? <span>{r.chars} characters in output</span> : null}
            <span>{r.latency_ms.toFixed(1)} ms</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}