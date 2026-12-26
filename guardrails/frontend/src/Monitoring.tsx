import { useCallback, useEffect, useMemo, useState } from "react";
import {
  fetchMonitoring,
  fetchPlatformTenants,
  type MonitoringOutcome,
  type MonitoringPeriod,
  type MonitoringQuery,
  type MonitoringSummary,
  type PlatformTenant,
  type SessionInfo,
} from "./api";
import { Logs } from "./Logs";
import { useTenantScope } from "./tenantScope";
import { PageShell, SegmentedControl, UnderlineTabs } from "./ui";

const REFRESH_MS = 10_000;
const LOCALE = "en-GB";
const PERIODS: { id: MonitoringPeriod; label: string }[] = [
  { id: "1h", label: "1h" },
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
  { id: "custom", label: "Custom" },
];
const OUTCOMES: { id: MonitoringOutcome; label: string; color: string }[] = [
  { id: "PASSED", label: "PASSED", color: "#5a9e2e" },
  { id: "GUARDRAIL_INTERVENED", label: "INTERVENED", color: "#d39b12" },
  { id: "BLOCKED", label: "BLOCKED", color: "#c94a2e" },
  { id: "RATE_LIMITED", label: "429", color: "#7b5ea7" },
];
const OUTCOME_COLOR: Record<MonitoringOutcome, string> = {
  PASSED: "#5a9e2e",
  GUARDRAIL_INTERVENED: "#a67c12",
  BLOCKED: "#c94a2e",
  RATE_LIMITED: "#7b5ea7",
};

type Tab = "overview" | "events";

function Card({ label, value, hint, color }: { label: string; value: string | number; hint?: string; color?: string }) {
  return (
    <div className="rounded-2xl border border-[var(--line)] bg-white px-5 py-4">
      <div className="text-xs uppercase tracking-[0.14em] text-[var(--muted)]">{label}</div>
      <div className="font-display mt-2 text-3xl font-semibold" style={{ color: color ?? "var(--sand)" }}>
        {value}
      </div>
      {hint ? <div className="mt-1 text-xs text-[var(--muted)]">{hint}</div> : null}
    </div>
  );
}

function fmtMs(v: number | null | undefined) {
  return v == null ? "—" : `${v.toFixed(v < 10 ? 1 : 0)} ms`;
}

function fmtTime(ms: number, withDate: boolean) {
  const d = new Date(ms);
  const hh = d.toLocaleTimeString(LOCALE, {
    hour: "2-digit",
    minute: "2-digit",
    second: withDate ? undefined : "2-digit",
  });
  return withDate ? `${d.toLocaleDateString(LOCALE, { day: "2-digit", month: "short" })} ${hh}` : hh;
}

function TimeSeries({ data }: { data: MonitoringSummary }) {
  const series = data.timeseries;
  const max = Math.max(
    1,
    ...series.map(
      (b) =>
        (b.PASSED ?? 0) +
        (b.GUARDRAIL_INTERVENED ?? 0) +
        (b.BLOCKED ?? 0) +
        (b.RATE_LIMITED ?? 0),
    ),
  );
  const W = 960;
  const H = 180;
  const pad = 24;
  const bw = (W - pad) / Math.max(1, series.length);
  const labelEvery = Math.max(1, Math.ceil(series.length / 8));
  const longPeriod = data.period === "7d" || data.period === "custom";
  const yTicks =
    max <= 0 ? [0] : max === 1 ? [0, 1] : [0, Math.ceil(max / 2), max];
  return (
    <svg viewBox={`0 0 ${W} ${H + 22}`} className="w-full" role="img" aria-label="Calls over time">
      {yTicks.map((tick) => {
        const f = max <= 0 ? 0 : tick / max;
        return (
        <g key={tick}>
          <line x1={pad} x2={W} y1={H - f * (H - 10)} y2={H - f * (H - 10)} stroke="#e3e9e5" />
          <text x={0} y={H - f * (H - 10) + 4} fontSize="10" fill="#5c6f65">
            {tick}
          </text>
        </g>
        );
      })}
      {series.map((b, i) => {
        let y = H;
        const x = pad + i * bw + 1;
        return (
          <g key={b.bucket_ms}>
            {OUTCOMES.map((o) => {
              const v = b[o.id] ?? 0;
              if (!v) return null;
              const h = (v / max) * (H - 10);
              y -= h;
              return <rect key={o.id} x={x} y={y} width={Math.max(1, bw - 2)} height={h} fill={o.color} rx={1} />;
            })}
            {i % labelEvery === 0 ? (
              <text x={x} y={H + 16} fontSize="10" fill="#5c6f65">
                {fmtTime(b.bucket_ms, longPeriod).slice(0, longPeriod ? 14 : 5)}
              </text>
            ) : null}
          </g>
        );
      })}
    </svg>
  );
}

function BreakdownTable({
  title,
  rows,
  empty,
  nameKey,
}: {
  title: string;
  rows: { name: string; total: number; blocked: number; intervened: number; rate_limited: number }[];
  empty: string;
  nameKey: string;
}) {
  if (rows.length === 0) {
    return (
      <div className="rounded-2xl border border-[var(--line)] bg-white p-5">
        <h3 className="font-display mb-3 text-lg font-semibold">{title}</h3>
        <p className="text-sm text-[var(--muted)]">{empty}</p>
      </div>
    );
  }
  return (
    <div className="rounded-2xl border border-[var(--line)] bg-white p-5 overflow-auto">
      <h3 className="font-display mb-3 text-lg font-semibold">{title}</h3>
      <table className="w-full text-left text-xs">
        <thead className="text-[var(--muted)]">
          <tr className="border-b border-[var(--line)]">
            <th className="py-2 pr-3 font-medium">{nameKey}</th>
            <th className="py-2 pr-3 text-right font-medium">Total</th>
            <th className="py-2 pr-3 text-right font-medium">Blocked</th>
            <th className="py-2 pr-3 text-right font-medium">Masked</th>
            <th className="py-2 text-right font-medium">429</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.name} className="border-b border-[var(--line)] last:border-b-0">
              <td className="py-2 pr-3 font-mono truncate max-w-[12rem]" title={r.name}>
                {r.name}
              </td>
              <td className="py-2 pr-3 text-right">{r.total}</td>
              <td className="py-2 pr-3 text-right">{r.blocked}</td>
              <td className="py-2 pr-3 text-right">{r.intervened}</td>
              <td className="py-2 text-right">{r.rate_limited}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Monitoring({ session }: { session: SessionInfo }) {
  const { tenantId: scopedTenant, isPlatform } = useTenantScope();
  const [tab, setTab] = useState<Tab>("overview");
  const [period, setPeriod] = useState<MonitoringPeriod>("24h");
  const [customFrom, setCustomFrom] = useState("");
  const [customTo, setCustomTo] = useState("");
  const [tenantFilter, setTenantFilter] = useState(scopedTenant);
  const [tenants, setTenants] = useState<PlatformTenant[]>([]);
  const [data, setData] = useState<MonitoringSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);

  const isPlatformAdmin = session.role === "platform_admin" && isPlatform;

  useEffect(() => {
    if (isPlatformAdmin) setTenantFilter(scopedTenant);
  }, [scopedTenant, isPlatformAdmin]);

  useEffect(() => {
    if (!isPlatformAdmin) return;
    fetchPlatformTenants()
      .then(setTenants)
      .catch(() => setTenants([]));
  }, [isPlatformAdmin]);

  const query: MonitoringQuery = useMemo(() => {
    const base: MonitoringQuery = {
      period,
      tenant_id: isPlatformAdmin && tenantFilter ? tenantFilter : undefined,
    };
    if (period === "custom" && customFrom && customTo) {
      const from_ms = Date.parse(customFrom);
      const to_ms = Date.parse(customTo);
      if (!Number.isNaN(from_ms) && !Number.isNaN(to_ms)) {
        return { ...base, from_ms, to_ms, period: "custom" };
      }
    }
    return base;
  }, [period, customFrom, customTo, tenantFilter, isPlatformAdmin]);

  const load = useCallback(async () => {
    try {
      const summary = await fetchMonitoring(query);
      setData(summary);
      setError(null);
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load monitoring");
    }
  }, [query]);

  useEffect(() => {
    if (period === "custom" && (!customFrom || !customTo)) return;
    void load();
    const id = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(id);
  }, [load, period, customFrom, customTo]);

  const total = data?.total ?? 0;
  const pct = (n: number) => (total ? `${Math.round((n / total) * 100)}% of total` : "—");

  const byGuardrail =
    data?.by_guardrail?.map((g) => ({
      name: g.guardrail,
      total: g.total,
      blocked: g.blocked,
      intervened: g.intervened,
      rate_limited: g.rate_limited,
    })) ?? [];

  const byCategory =
    data?.by_category?.map((c) => ({
      name: c.category,
      total: c.total,
      blocked: c.blocked,
      intervened: c.intervened,
      rate_limited: c.rate_limited,
    })) ?? [];

  return (
    <PageShell
      title="Monitoring"
      subtitle={
        <>
          Metadata only: outcomes, reasons, entity counts, and latency. No prompt text. Refreshes every 10s
          {updatedAt ? ` · last update ${fmtTime(updatedAt, false)}` : ""}.
        </>
      }
      actions={
        <>
          {isPlatformAdmin ? (
            <select
              className="input text-xs"
              aria-label="Tenant filter"
              value={tenantFilter}
              onChange={(e) => setTenantFilter(e.target.value)}
            >
              <option value="">All tenants</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          ) : null}
          <SegmentedControl value={period} options={PERIODS} onChange={setPeriod} ariaLabel="Period" />
        </>
      }
    >
      {period === "custom" ? (
        <p className="flex flex-wrap items-center gap-2 text-xs text-[var(--muted)]">
          <label>
            From{" "}
            <input type="datetime-local" className="input" value={customFrom} onChange={(e) => setCustomFrom(e.target.value)} />
          </label>
          <label>
            To{" "}
            <input type="datetime-local" className="input" value={customTo} onChange={(e) => setCustomTo(e.target.value)} />
          </label>
        </p>
      ) : null}

      <UnderlineTabs
        value={tab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "events", label: "Event log" },
        ]}
        onChange={setTab}
      />

      {error ? (
        <div className="rounded-xl border border-[var(--cashew)]/40 bg-[var(--cashew)]/10 px-4 py-3 text-sm">{error}</div>
      ) : null}

      {tab === "events" ? <Logs session={session} query={query} embedded /> : null}

      {tab === "overview" ? (
        <>
          <section className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
            <Card label="Calls" value={total} hint={`period ${data?.period ?? period}`} />
            <Card
              label="Passed"
              value={data?.by_outcome.PASSED ?? 0}
              hint={pct(data?.by_outcome.PASSED ?? 0)}
              color={OUTCOME_COLOR.PASSED}
            />
            <Card
              label="Intervened"
              value={data?.by_outcome.GUARDRAIL_INTERVENED ?? 0}
              hint={pct(data?.by_outcome.GUARDRAIL_INTERVENED ?? 0)}
              color={OUTCOME_COLOR.GUARDRAIL_INTERVENED}
            />
            <Card
              label="Blocked"
              value={data?.by_outcome.BLOCKED ?? 0}
              hint={pct(data?.by_outcome.BLOCKED ?? 0)}
              color={OUTCOME_COLOR.BLOCKED}
            />
            <Card
              label="429"
              value={data?.by_outcome.RATE_LIMITED ?? 0}
              hint={pct(data?.by_outcome.RATE_LIMITED ?? 0)}
              color={OUTCOME_COLOR.RATE_LIMITED}
            />
            <Card label="Latency p50" value={fmtMs(data?.latency_ms.p50)} />
            <Card label="Latency p95" value={fmtMs(data?.latency_ms.p95)} />
          </section>

          <section className="rounded-2xl border border-[var(--line)] bg-white p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-lg font-semibold">
                Calls per {data?.bucket_seconds === 300 ? "5 min" : "hour"}
              </h3>
              <div className="flex gap-3 text-xs text-[var(--muted)]">
                {OUTCOMES.map((o) => (
                  <span key={o.id} className="flex items-center gap-1">
                    <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: o.color }} />
                    {o.label}
                  </span>
                ))}
              </div>
            </div>
            {data && seriesHasCalls(data) ? (
              <TimeSeries data={data} />
            ) : data ? (
              <p className="text-sm text-[var(--muted)] py-8 text-center">No calls in this period.</p>
            ) : (
              <p className="text-sm text-[var(--muted)]">Loading…</p>
            )}
          </section>

          <section className="grid gap-6 md:grid-cols-2">
            <BreakdownTable
              title="By guardrail"
              nameKey="Guardrail"
              rows={byGuardrail}
              empty="No guardrail activity in this period."
            />
            <BreakdownTable
              title="By category"
              nameKey="Category"
              rows={byCategory}
              empty="No categorized activity in this period."
            />
          </section>
        </>
      ) : null}
    </PageShell>
  );
}

function seriesHasCalls(data: MonitoringSummary): boolean {
  return data.timeseries.some(
    (b) =>
      (b.PASSED ?? 0) +
        (b.GUARDRAIL_INTERVENED ?? 0) +
        (b.BLOCKED ?? 0) +
        (b.RATE_LIMITED ?? 0) >
      0,
  );
}