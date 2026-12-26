import { useCallback, useEffect, useMemo, useState, useTransition } from "react";
import {
  createPlatformTenant,
  fetchFeatures,
  fetchGuardrailMeta,
  fetchOverview,
  fetchPlatformTenants,
  type FeaturesPayload,
  type GuardrailMeta,
  type Overview,
  type PlatformTenant,
  type SessionInfo,
} from "./api";
import { TenantScopeProvider, useTenantScope } from "./tenantScope";
import { BaselineControls } from "./BaselineControls";
import { GuardrailsPage } from "./GuardrailsPage";
import { Catalog } from "./Catalog";
import { Monitoring } from "./Monitoring";
import { EngineCaju } from "./engines/EngineCaju";
import { EngineGuardrailsAi } from "./engines/EngineGuardrailsAi";
import { EngineNemo } from "./engines/EngineNemo";
import { GatewayPage } from "./GatewayPage";
import { SecurityPage } from "./SecurityPage";
import { signOut } from "./auth";
import { formatProfile, formatRole } from "./formatters";
import { Icon } from "./ui";
import brandMark from "./assets/caju-brand-mark.png";

type Page =
  | "guardrail"
  | "controls"
  | "monitoring"
  | "owasp-catalog"
  | "engine-caju"
  | "engine-nemo"
  | "engine-guardrails-ai"
  | "gateway"
  | "security";

type NavItem = { id: Page; label: string; icon: Parameters<typeof Icon>[0]["name"]; section?: string };

const CORE_NAV: NavItem[] = [
  { id: "guardrail", label: "Guardrails", icon: "shield", section: "CORE" },
  { id: "gateway", label: "Gateway", icon: "layers", section: "CORE" },
  { id: "controls", label: "Baseline controls", icon: "settings", section: "CORE" },
  { id: "owasp-catalog", label: "OWASP Catalog", icon: "alert", section: "CORE" },
  { id: "monitoring", label: "Monitoring", icon: "barChart", section: "CORE" },
];

const ENGINE_NAV: NavItem[] = [
  { id: "engine-caju", label: "Caju AI (Native)", icon: "shield", section: "ENGINES" },
  { id: "engine-nemo", label: "NVIDIA NeMo", icon: "cpu", section: "ENGINES" },
  { id: "engine-guardrails-ai", label: "Guardrails AI", icon: "list", section: "ENGINES" },
];

const ACCOUNT_NAV: NavItem[] = [{ id: "security", label: "Security", icon: "key", section: "Account" }];

const ALL_PAGES: Page[] = [
  "guardrail",
  "controls",
  "monitoring",
  "owasp-catalog",
  "engine-caju",
  "engine-nemo",
  "engine-guardrails-ai",
  "gateway",
  "security",
];

const LEGACY_HASH: Record<string, Page> = {
  monitoria: "monitoring",
  "catalogo-asp": "owasp-catalog",
};

function pageFromHash(): Page {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const mapped = (LEGACY_HASH[raw] ?? raw) as Page;
  return ALL_PAGES.includes(mapped) ? mapped : "guardrail";
}

function renderNavBlock(items: NavItem[], page: Page, navigateTo: (p: Page) => void) {
  return items.map((item, index) => {
    const showSection = item.section && (index === 0 || items[index - 1]?.section !== item.section);
    return (
      <div key={item.id} style={{ display: "contents" }}>
        {showSection ? <div className="nav-section-label">{item.section}</div> : null}
        <a
          href={`#/${item.id}`}
          className={`nav-item ${page === item.id ? "active" : ""}`}
          aria-current={page === item.id ? "page" : undefined}
          onClick={(e) => {
            e.preventDefault();
            navigateTo(item.id);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              navigateTo(item.id);
            }
          }}
        >
          <Icon name={item.icon} />
          <span>{item.label}</span>
        </a>
      </div>
    );
  });
}

function PlatformTenantSwitcher() {
  const { tenantId, setTenantId, isPlatform, bumpRevision } = useTenantScope();
  const [tenants, setTenants] = useState<PlatformTenant[]>([]);
  const [modal, setModal] = useState(false);
  const [newName, setNewName] = useState("");
  const [newKey, setNewKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!isPlatform) return;
    fetchPlatformTenants()
      .then(setTenants)
      .catch(() => setTenants([]));
  }, [isPlatform, tenantId, modal]);

  if (!isPlatform) return null;

  async function onCreate() {
    if (!newName.trim()) return;
    setBusy(true);
    setErr(null);
    try {
      const created = await createPlatformTenant(newName.trim());
      setTenants((prev) => [...prev.filter((t) => t.id !== created.id), { id: created.id, name: created.name }]);
      setTenantId(created.id);
      bumpRevision();
      setNewKey(created.tenant_app_key?.api_key ?? null);
      setNewName("");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
  <>
    <label className="flex flex-col gap-1 text-xs text-[var(--muted)]">
      Tenant
      <select
        className="input text-xs min-w-[10rem]"
        aria-label="Active tenant"
        value={tenantId}
        onChange={(e) => {
          if (e.target.value === "__new__") {
            setModal(true);
            return;
          }
          setTenantId(e.target.value);
          bumpRevision();
        }}
      >
        <option value="default">default</option>
        {tenants.map((t) => (
          <option key={t.id} value={t.id}>
            {t.name}
          </option>
        ))}
        <option value="__new__">+ New tenant</option>
      </select>
    </label>
    {modal ? (
      <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="new-tenant-title">
        <div className="modal card card-pad-lg max-w-md w-full">
          <h2 id="new-tenant-title" className="font-display text-lg font-semibold mb-2">
            New tenant
          </h2>
          <p className="text-sm text-[var(--muted)] mb-4">Creates gateway presets (Groq + OpenRouter), a tenant_app key, and the native Caju guardrail presets.</p>
          {err ? <div className="alert alert-error mb-3">{err}</div> : null}
          {newKey ? (
            <div className="rounded-xl border border-[var(--line)] bg-[var(--panel-2)] p-3 text-sm mb-3 space-y-2">
              <p className="font-semibold text-[var(--cashew)]">Copy the gateway API key now — it is shown only once.</p>
              <code className="block break-all text-xs">{newKey}</code>
              <button type="button" className="btn btn-ghost text-xs" onClick={() => navigator.clipboard?.writeText(newKey)}>
                Copy
              </button>
            </div>
          ) : (
            <input
              className="input mb-3"
              placeholder="Tenant display name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
          )}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn btn-ghost" onClick={() => { setModal(false); setNewKey(null); setErr(null); }}>
              {newKey ? "Done" : "Cancel"}
            </button>
            {!newKey ? (
              <button type="button" className="btn btn-primary" disabled={busy || !newName.trim()} onClick={() => void onCreate()}>
                {busy ? "Creating…" : "Create"}
              </button>
            ) : null}
          </div>
        </div>
      </div>
    ) : null}
  </>
  );
}

function AppShell({ session }: { session: SessionInfo }) {
  const { tenantId, revision } = useTenantScope();
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState<Page>(pageFromHash);
  const [meta, setMeta] = useState<GuardrailMeta | null>(null);
  const [products, setProducts] = useState<FeaturesPayload | null>(null);
  const [, startTransition] = useTransition();


  const navItems = useMemo(() => {
    if (products && !products.open_gateway) return [...CORE_NAV];
    return [...CORE_NAV, ...ENGINE_NAV];
  }, [products]);

  const topbarTitle = { main: "Caju AI", sub: "Gateway" };

  const refresh = useCallback(async () => {
    try {
      const overview = await fetchOverview(session.role === "platform_admin" ? tenantId : undefined);
      startTransition(() => {
        setData(overview);
        setError(null);
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard");
    }
  }, [session.role, tenantId]);

  const loadMeta = useCallback(() => {
    fetchGuardrailMeta()
      .then(setMeta)
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  useEffect(() => {
    void refresh();
    loadMeta();
    fetchFeatures(session.role === "platform_admin" ? tenantId : undefined)
      .then(setProducts)
      .catch(() => setProducts(null));
    const id = window.setInterval(() => void refresh(), 10_000);
    const onHash = () => setPage(pageFromHash());
    window.addEventListener("hashchange", onHash);
    return () => {
      window.clearInterval(id);
      window.removeEventListener("hashchange", onHash);
    };
  }, [refresh, loadMeta, revision, session.role, tenantId]);

  useEffect(() => {
    if (!products) return;
    const allowed = new Set([...navItems, ...ACCOUNT_NAV].map((n) => n.id));
    if (!allowed.has(page)) {
      const fallback: Page = navItems[0]?.id ?? "guardrail";
      navigateTo(fallback);
    }
  }, [products, navItems, page]);

  function navigateTo(next: Page) {
    const path = `#/${next}`;
    if (window.location.hash !== path) {
      window.location.hash = path;
    } else {
      setPage(next);
    }
  }

  const profileLabel = formatProfile(data?.active_profile ?? "—");
  const roleLabel = formatRole(session.role);

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <img src={brandMark} width={32} height={32} alt="Caju AI Gateway" className="shrink-0" />
          <span>
            {topbarTitle.main} <small>{topbarTitle.sub}</small>
          </span>
        </div>
        <div className="topbar-right">
          <span className="status-pill">
            <span className="live-dot inline-block h-2 w-2 rounded-full bg-[var(--leaf)]" />
            Live
          </span>
        </div>
      </header>

      <nav className="sidebar w-60 flex flex-col" aria-label="Main menu">
        <div className="px-3 pt-3 pb-2 border-b border-[var(--line)]">
          <PlatformTenantSwitcher />
        </div>
        <div className="sidebar-nav">
          {renderNavBlock(navItems, page, navigateTo)}
          {renderNavBlock(ACCOUNT_NAV, page, navigateTo)}
        </div>
        <div className="sidebar-footer">
          {session.email ? <div className="sidebar-footer-email">{session.email}</div> : null}
          <div className="sidebar-pills">
            {data?.active_profile ? <span className="sidebar-pill">{profileLabel}</span> : null}
            <span className="sidebar-pill">{roleLabel}</span>
          </div>
          <button type="button" className="btn btn-ghost sidebar-signout-single" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </nav>

      <main className="main">
        {error ? (
          <div className="max-w-6xl mx-auto px-6 pt-6">
            {error ? <div className="alert alert-error">{error}</div> : null}
          </div>
        ) : null}
        {page === "guardrail" ? <GuardrailsPage key={`gr-${revision}`} meta={meta} onMetaNeeded={loadMeta} /> : null}
        {page === "controls" ? <BaselineControls key={`bc-${revision}`} session={session} /> : null}
        {page === "monitoring" ? <Monitoring key={`mon-${revision}`} session={session} /> : null}
        {page === "owasp-catalog" ? <Catalog /> : null}
        {page === "gateway" ? <GatewayPage key={`gw-${revision}`} session={session} /> : null}
        {page === "engine-caju" ? <EngineCaju key={`ec-${revision}`} meta={meta} onMetaNeeded={loadMeta} /> : null}
        {page === "engine-nemo" ? <EngineNemo key={`en-${revision}`} meta={meta} onMetaNeeded={loadMeta} /> : null}
        {page === "engine-guardrails-ai" ? (
          <EngineGuardrailsAi key={`eg-${revision}`} meta={meta} onMetaNeeded={loadMeta} />
        ) : null}
        {page === "security" ? <SecurityPage session={session} /> : null}
      </main>
    </>
  );
}

export default function App({ session }: { session: SessionInfo }) {
  return (
    <TenantScopeProvider session={session}>
      <AppShell session={session} />
    </TenantScopeProvider>
  );
}