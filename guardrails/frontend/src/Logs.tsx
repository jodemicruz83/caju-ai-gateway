import { useCallback, useEffect, useState } from "react";
import {
  fetchEvents,
  type MonitoringEvent,
  type MonitoringQuery,
  type SessionInfo,
} from "./api";
import { EmptyState } from "./EmptyState";
import { PageShell } from "./ui";

const LOCALE = "en-GB";
const PAGE = 50;

const OUTCOME_CLASS: Record<string, string> = {
  PASSED: "tag-primary",
  GUARDRAIL_INTERVENED: "tag-amber",
  BLOCKED: "tag-red",
  RATE_LIMITED: "tag-purple",
};

type Props = {
  session: SessionInfo;
  query: MonitoringQuery;
  embedded?: boolean;
};

export function Logs({ session, query, embedded }: Props) {
  const [outcome, setOutcome] = useState("");
  const [guardrail, setGuardrail] = useState("");
  const [category, setCategory] = useState("");
  const [offset, setOffset] = useState(0);
  const [events, setEvents] = useState<MonitoringEvent[]>([]);
  const [names, setNames] = useState<string[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const d = await fetchEvents({
        period: query.period === "custom" ? "custom" : query.period ?? "24h",
        from_ms: query.from_ms,
        to_ms: query.to_ms,
        tenant_id: query.tenant_id,
        outcome,
        guardrail,
        category,
        limit: PAGE,
        offset,
      });
      setEvents(d.events);
      setNames(d.guardrails);
      setTotal(d.total);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [query, outcome, guardrail, category, offset]);

  useEffect(() => {
    setOffset(0);
  }, [query.period, query.from_ms, query.to_ms, query.tenant_id, outcome, guardrail, category]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 10_000);
    return () => window.clearInterval(id);
  }, [load]);

  const page = Math.floor(offset / PAGE) + 1;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  const body = (
    <>
      <div className="flex flex-wrap items-end gap-2">
        <select className="input" style={{ width: 200 }} value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label="Outcome">
          <option value="">All outcomes</option>
          <option value="PASSED">PASSED</option>
          <option value="GUARDRAIL_INTERVENED">INTERVENED</option>
          <option value="BLOCKED">BLOCKED</option>
          <option value="RATE_LIMITED">429 / RATE_LIMITED</option>
        </select>
        <select className="input" style={{ width: 220 }} value={guardrail} onChange={(e) => setGuardrail(e.target.value)} aria-label="Guardrail">
          <option value="">All guardrails</option>
          {names.map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </select>
        <input
          className="input"
          style={{ width: 200 }}
          placeholder="Category filter"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          aria-label="Category"
        />
        <span className="hint">
          {events.length} shown · {total} total
        </span>
        <button type="button" className="btn ml-auto" onClick={() => void load()}>
          Refresh
        </button>
      </div>
      {error ? <div className="alert alert-error">{error}</div> : null}
      {events.length === 0 && !error ? (
        <div className="card">
          <EmptyState title="No events in this period" subtitle="Adjust filters or the time range to see guardrail activity." compact />
        </div>
      ) : (
        <div className="card table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Route</th>
                <th>Type</th>
                {session.role === "platform_admin" ? <th>Tenant</th> : null}
                <th>Outcome</th>
                <th>Category</th>
                <th>Reason</th>
                <th>Guardrail</th>
                <th>Detector</th>
                <th className="num">Latency</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={i}>
                  <td style={{ whiteSpace: "nowrap" }}>{new Date(e.ts_ms).toLocaleString(LOCALE)}</td>
                  <td>
                    <span className="mono">{e.endpoint}</span>
                  </td>
                  <td>{e.input_type === "request" ? "input" : "output"}</td>
                  {session.role === "platform_admin" ? <td className="mono">{e.tenant_id ?? "—"}</td> : null}
                  <td>
                    <span className={`tag ${OUTCOME_CLASS[e.outcome] ?? ""}`}>
                      {e.outcome === "GUARDRAIL_INTERVENED" ? "INTERVENED" : e.outcome}
                    </span>
                  </td>
                  <td className="mono">{e.category ?? "—"}</td>
                  <td>
                    <span className="mono">{e.blocked_reason ?? "—"}</span>
                  </td>
                  <td>{e.guardrail ?? "—"}</td>
                  <td className="mono">{e.detector ?? "—"}</td>
                  <td className="num">{e.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="row">
        <button type="button" className="btn" disabled={offset <= 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
          Previous
        </button>
        <span className="hint">
          Page {page} of {pages}
        </span>
        <button type="button" className="btn" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
          Next
        </button>
      </div>
    </>
  );

  if (embedded) {
    return <div className="space-y-4 anim-rise">{body}</div>;
  }

  return (
    <PageShell
      title="Event log"
      subtitle={
        <>
          Each call with time, route, guardrail, category, and outcome. Prompt text is never stored.
          {session.role === "platform_admin" ? " Platform-wide view when no tenant is selected." : ""}
        </>
      }
    >
      {body}
    </PageShell>
  );
}