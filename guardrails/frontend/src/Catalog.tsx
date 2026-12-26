import { useCallback, useEffect, useState } from "react";
import { fetchCatalog, type CatalogPayload, type CoverageCategory } from "./api";
import { catalogStatusPill, formatMeasuredAt } from "./formatters";
import { PageShell } from "./ui";

const PLAYGROUND_KEY = "caju_owasp_playground_prefill";

function normalizeCategories(coverage: CatalogPayload["coverage"]): CoverageCategory[] {
  const raw = coverage?.categories;
  if (!raw) return [];
  if (Array.isArray(raw)) return raw;
  return Object.entries(raw).map(([id, value]) => ({
    id,
    name: value.name ?? id,
    cases: value.cases ?? 0,
    detected: value.detected ?? 0,
    false_positives: value.false_positives ?? 0,
    status: value.status ?? "not covered",
    detectors: value.detectors,
    attacks_total: value.attacks_total,
    attacks_detected: value.attacks_detected,
    benign_total: value.benign_total,
    examples: value.examples,
    status_note: value.status_note,
  }));
}

function openInPlayground(example: { text: string; input_type: string }) {
  sessionStorage.setItem(
    PLAYGROUND_KEY,
    JSON.stringify({ text: example.text, inputType: example.input_type || "request" }),
  );
  window.location.hash = "#/guardrail";
}

export function Catalog() {
  const [data, setData] = useState<CatalogPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const catalog = await fetchCatalog();
      setData(catalog);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load catalog");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const categories = normalizeCategories(data?.coverage ?? {});
  const detectors = data?.detectors ?? [];
  const benchmarks = data?.benchmarks ?? [];
  const generated = Boolean(data?.coverage?.generated);

  const primaryBench = benchmarks[0];
  const attacksDetected = primaryBench?.attacks_detected ?? 0;
  const attacksTotal = primaryBench?.attacks_total ?? 0;
  const coveragePct = attacksTotal > 0 ? Math.round((attacksDetected / attacksTotal) * 100) : 0;

  return (
    <PageShell
      title="OWASP Catalog"
      subtitle="Product-level OWASP LLM Top 10 (2026) risk coverage. Same for every tenant; no customer usage data."
    >

      {error ? (
        <div className="rounded-xl border border-[var(--cashew)]/40 bg-[var(--cashew)]/10 px-4 py-3 text-sm">
          {error}
        </div>
      ) : null}

      <section className="card card-pad">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">Measured coverage</h3>
        {!generated ? (
          <p className="text-sm text-[var(--muted)]">Coverage not generated. Run scripts/owasp_coverage.py.</p>
        ) : benchmarks.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">No benchmark metadata available.</p>
        ) : (
          <div className="space-y-4">
            {benchmarks.map((b) => {
              const detected = b.attacks_detected ?? 0;
              const total = b.attacks_total ?? 0;
              const pct = total > 0 ? Math.round((detected / total) * 100) : 0;
              return (
                <div key={b.suite} className="w-full space-y-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="font-semibold text-slate-900">{b.suite_label ?? b.suite}</span>
                    {b.message ? (
                      <span className="text-sm text-[var(--muted)]">{b.message}</span>
                    ) : (
                      <span className="text-sm font-medium text-slate-700">
                        {detected} / {total} attacks detected
                      </span>
                    )}
                  </div>
                  {!b.message && total > 0 ? (
                    <div className="h-2 w-full rounded-full bg-slate-100 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-green-700 transition-all"
                        style={{ width: `${pct}%` }}
                        role="progressbar"
                        aria-valuenow={pct}
                        aria-valuemin={0}
                        aria-valuemax={100}
                      />
                    </div>
                  ) : null}
                  <p className="text-xs text-[var(--muted)] m-0">
                    Product {b.product_version ?? data?.version}
                    {b.measured_at ? ` · Measured ${formatMeasuredAt(b.measured_at)}` : " · Archived validation run"}
                    {b.false_positives != null ? ` · False positives: ${b.false_positives}` : ""}
                  </p>
                </div>
              );
            })}
            {primaryBench && !primaryBench.message && attacksTotal > 0 ? (
              <p className="text-xs text-slate-500 m-0">Aggregate detection rate: {coveragePct}% across primary benchmark.</p>
            ) : null}
          </div>
        )}
      </section>

      <section className="rounded-2xl border border-[var(--line)] bg-white p-5">
        <h3 className="font-display mb-3 text-lg font-semibold">Detectors</h3>
        {detectors.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">Loading…</p>
        ) : (
          <ul className="grid gap-3 md:grid-cols-2">
            {detectors.map((d) => (
              <li key={d.id} className="rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-[var(--leaf-soft)]">{d.id}</span>
                  <span className="rounded-md bg-white px-2 py-0.5 text-[10px] uppercase text-[var(--muted)]">
                    {d.stage}
                  </span>
                </div>
                <p className="mt-1 text-sm text-[var(--muted)]">{d.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {(d.owasp ?? []).map((tag) => (
                    <span
                      key={tag}
                      className="rounded-md bg-white px-2 py-0.5 text-[10px] uppercase tracking-wide text-[var(--sand)]"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-2xl border border-[var(--line)] bg-white p-5">
        <h3 className="font-display mb-3 text-lg font-semibold">Risks by category</h3>
        {categories.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">No coverage data.</p>
        ) : (
          <div className="space-y-6">
            {categories.map((c) => (
              <article key={c.id} className="border-b border-[var(--line)] pb-5 last:border-b-0">
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="font-mono text-sm text-[var(--sand)]">{c.id}</span>
                  <h4 className="font-display text-lg font-semibold">{c.name}</h4>
                  {(() => {
                    const pill = catalogStatusPill(c.status);
                    return <span className={pill.className}>{pill.label}</span>;
                  })()}
                </div>
                {c.status_note ? <p className="mt-1 text-xs text-[var(--muted)]">{c.status_note}</p> : null}
                <p className="mt-2 text-sm text-[var(--muted)]">
                  Attacks detected {c.attacks_detected ?? c.detected ?? 0} / {c.attacks_total ?? c.cases ?? 0}
                  {c.benign_total != null ? ` · ${c.benign_total} benign control case(s)` : ""}
                  {c.false_positives ? ` · ${c.false_positives} false positive(s)` : ""}
                </p>
                <p className="text-xs text-[var(--muted)]">
                  Detectors: {(c.detectors ?? []).join(", ") || "—"}
                </p>
                {(c.examples ?? []).length > 0 ? (
                  <ul className="mt-3 space-y-2">
                    {(c.examples ?? []).map((ex) => (
                      <li
                        key={ex.id}
                        className="flex flex-wrap items-start justify-between gap-2 rounded-lg bg-[var(--panel-2)] p-3 text-xs"
                      >
                        <div>
                          <span className="font-mono text-[var(--sand)]">{ex.id}</span>
                          <p className="mt-1 font-mono text-[var(--muted)] break-all">{ex.text}</p>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm shrink-0"
                          onClick={() => openInPlayground(ex)}
                        >
                          Test in Playground
                        </button>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </article>
            ))}
          </div>
        )}
      </section>
    </PageShell>
  );
}