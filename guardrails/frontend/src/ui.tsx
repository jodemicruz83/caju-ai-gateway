import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

// ---- icons ---------------------------------------------------------------------

type IconName =
  | "shield" | "activity" | "list" | "grid" | "lock" | "settings" | "book" | "plus" | "trash" | "check"
  | "search" | "upload" | "x" | "chevron" | "edit" | "download" | "copy" | "info" | "alert" | "play"
  | "barChart" | "layers" | "box" | "cpu" | "key";

export type { IconName };

const PATHS: Record<IconName, ReactNode> = {
  shield: <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" />,
  activity: <path d="M3 12h4l3-8 4 16 3-8h4" />,
  list: <><path d="M8 6h13M8 12h13M8 18h13" /><path d="M3 6h.01M3 12h.01M3 18h.01" /></>,
  grid: <><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></>,
  lock: <><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 018 0v4" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z" /></>,
  book: <><path d="M4 19.5A2.5 2.5 0 016.5 17H20V3H6.5A2.5 2.5 0 004 5.5v14z" /><path d="M20 17v4H6.5" /></>,
  plus: <path d="M12 5v14M5 12h14" />,
  trash: <><path d="M3 6h18" /><path d="M8 6V4h8v2" /><path d="M6 6l1 14h10l1-14" /><path d="M10 11v5M14 11v5" /></>,
  check: <path d="M5 12.5l4.5 4.5L19 7.5" />,
  search: <><circle cx="11" cy="11" r="7" /><path d="M21 21l-4.3-4.3" /></>,
  upload: <><path d="M12 16V4" /><path d="M7 9l5-5 5 5" /><path d="M5 20h14" /></>,
  x: <path d="M6 6l12 12M18 6L6 18" />,
  chevron: <path d="M6 9l6 6 6-6" />,
  edit: <><path d="M12 20h9" /><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4 12.5-12.5z" /></>,
  download: <><path d="M12 4v12" /><path d="M7 11l5 5 5-5" /><path d="M5 20h14" /></>,
  copy: <><rect x="9" y="9" width="12" height="12" rx="2" /><path d="M5 15V5a2 2 0 012-2h10" /></>,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></>,
  alert: <><path d="M12 3l10 18H2L12 3z" /><path d="M12 10v5M12 18h.01" /></>,
  play: <path d="M6 4l14 8-14 8V4z" />,
  barChart: <path d="M6 20V10M12 20V4M18 20v-6" />,
  layers: <><path d="M12 2L2 7l10 5 10-5-10-5z" /><path d="M2 17l10 5 10-5" /><path d="M2 12l10 5 10-5" /></>,
  box: <><path d="M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z" /><path d="M3.3 7.3L12 12l8.7-4.7M12 22V12" /></>,
  cpu: <><rect x="4" y="4" width="16" height="16" rx="2" /><path d="M9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2M9 9h6v6H9z" /></>,
  key: <><path d="M15.5 7.5l-8 8a2.12 2.12 0 103 3l8-8" /><path d="M17 3l4 4" /><circle cx="7.5" cy="15.5" r="1.5" /></>,
};

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {PATHS[name]}
    </svg>
  );
}

// ---- small pieces ----------------------------------------------------------------

export function Toggle({
  on,
  onChange,
  label,
  disabled,
}: {
  on: boolean;
  onChange: (v: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      className={`toggle ${on ? "on" : ""}`}
      onClick={() => onChange(!on)}
    />
  );
}

export function Tooltip({ text }: { text: string }) {
  return (
    <span className="tip" tabIndex={0}>
      <span className="tip-icon">?</span>
      <span className="tip-bubble" role="tooltip">{text}</span>
    </span>
  );
}

export function Field({ label, required, tip, hint, children }: {
  label: string; required?: boolean; tip?: string; hint?: string; children: ReactNode;
}) {
  return (
    <div className="field">
      <label>
        {label}
        {required ? <span className="req">*</span> : null}
        {tip ? <Tooltip text={tip} /> : null}
      </label>
      {children}
      {hint ? <span className="hint">{hint}</span> : null}
    </div>
  );
}

export function Modal({ title, onClose, children, footer, size, top }: {
  title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; size?: "sm"; top?: boolean;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return createPortal(
    <div className={`overlay ${top ? "top" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
      <div className={`modal ${size ?? ""}`}>
        <div className="modal-head">
          <h2>{title}</h2>
          <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}><Icon name="x" /></button>
        </div>
        {children}
        {footer ? <div className="modal-foot">{footer}</div> : null}
      </div>
    </div>,
    document.body,
  );
}

export type Option = { value: string; label: string; group?: string; hint?: string };

/** Searchable, optionally grouped dropdown. */
export function Select({ value, options, onChange, placeholder, searchable, renderValue, ariaLabel }: {
  value: string | null; options: Option[]; onChange: (v: string) => void; placeholder?: string;
  searchable?: boolean; renderValue?: (o: Option) => ReactNode; ariaLabel?: string;
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [open]);
  const selected = options.find((o) => o.value === value) ?? null;
  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase();
    return t ? options.filter((o) => `${o.label} ${o.group ?? ""} ${o.value}`.toLowerCase().includes(t)) : options;
  }, [options, q]);
  const groups: { name: string | undefined; items: Option[] }[] = [];
  for (const o of filtered) {
    const last = groups[groups.length - 1];
    if (last && last.name === o.group) last.items.push(o);
    else groups.push({ name: o.group, items: [o] });
  }
  return (
    <div className="select" ref={ref}>
      <button type="button" className={`select-btn ${open ? "open" : ""}`} aria-label={ariaLabel} aria-haspopup="listbox"
        aria-expanded={open} onClick={() => { setOpen(!open); setQ(""); }}>
        <span>
          {selected ? (renderValue ? renderValue(selected) : selected.label) : <span className="placeholder">{placeholder ?? "Select"}</span>}
        </span>
        <Icon name="chevron" size={16} />
      </button>
      {open ? (
        <div className="select-menu" role="listbox">
          {searchable ? (
            <input autoFocus className="input select-search" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} />
          ) : null}
          {filtered.length === 0 ? <div className="select-empty">Nothing found</div> : null}
          {groups.map((g, gi) => (
            <div key={gi}>
              {g.name ? <div className="select-group">{g.name}</div> : null}
              {g.items.map((o) => (
                <button key={o.value} type="button" role="option" aria-selected={o.value === value}
                  className={`select-opt ${o.value === value ? "sel" : ""}`}
                  onClick={() => { onChange(o.value); setOpen(false); }}>
                  <span>{o.label}</span>
                  {o.hint ? <small>{o.hint}</small> : o.value === value ? <Icon name="check" size={14} /> : null}
                </button>
              ))}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export const ACTION_OPTIONS: Option[] = [
  { value: "BLOCK", label: "Block" },
  { value: "MASK", label: "Mask" },
];

export function ActionBadge({ action }: { action: string }) {
  return action === "BLOCK" ? <span className="tag tag-red">Block</span> : <span className="tag tag-amber">Mask</span>;
}

export const MODE_LABEL: Record<string, string> = {
  pre_call: "pre_call",
  post_call: "post_call",
  during_call: "during_call",
  logging_only: "logging_only",
};

export function ModeTag({ mode }: { mode: string }) {
  const cls =
    mode === "pre_call"
      ? "tag-primary"
      : mode === "post_call"
        ? "tag-blue"
        : mode === "during_call"
          ? "tag-green"
          : "tag-amber";
  return <span className={`tag ${cls}`}>{MODE_LABEL[mode] ?? mode}</span>;
}

export function fmtDate(iso: string): string {
  return new Date(iso).toLocaleString("en-US", { dateStyle: "short", timeStyle: "short" });
}

export function PageShell({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="max-w-6xl mx-auto px-6 py-6 space-y-6 anim-rise">
      <header className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
          {subtitle ? <p className="mt-1 text-sm text-slate-500">{subtitle}</p> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div> : null}
      </header>
      {children}
    </div>
  );
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
}: {
  value: T;
  options: { id: T; label: string }[];
  onChange: (id: T) => void;
  ariaLabel: string;
}) {
  return (
    <div className="bg-slate-100 p-1 rounded-lg inline-flex items-center gap-1" role="group" aria-label={ariaLabel}>
      {options.map((o) => (
        <button
          key={o.id}
          type="button"
          aria-pressed={value === o.id}
          className={
            value === o.id
              ? "px-3 py-1.5 rounded-md bg-white text-slate-900 shadow-xs text-xs font-medium"
              : "px-3 py-1.5 rounded-md text-slate-600 text-xs font-medium hover:text-slate-900"
          }
          onClick={() => onChange(o.id)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function UnderlineTabs<T extends string>({
  value,
  tabs,
  onChange,
}: {
  value: T;
  tabs: { id: T; label: string }[];
  onChange: (id: T) => void;
}) {
  return (
    <div className="flex gap-1 border-b border-slate-200" role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={value === t.id}
          className={
            value === t.id
              ? "px-4 py-2.5 text-sm border-b-2 border-green-700 text-green-700 font-medium -mb-px"
              : "px-4 py-2.5 text-sm text-slate-600 hover:text-slate-900 font-medium"
          }
          onClick={() => onChange(t.id)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}
