import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import type { SessionInfo } from "./api";

const STORAGE_KEY = "caju_platform_selected_tenant";

type TenantScopeValue = {
  tenantId: string;
  setTenantId: (id: string) => void;
  isPlatform: boolean;
  revision: number;
  bumpRevision: () => void;
};

const TenantScopeContext = createContext<TenantScopeValue | null>(null);

export function TenantScopeProvider({ session, children }: { session: SessionInfo; children: ReactNode }) {
  const isPlatform = session.role === "platform_admin";
  const [tenantId, setTenantIdState] = useState(() => {
    if (!isPlatform) return session.tenant_id ?? "default";
    return sessionStorage.getItem(STORAGE_KEY) || "default";
  });
  const [revision, setRevision] = useState(0);

  const setTenantId = useCallback(
    (id: string) => {
      setTenantIdState(id);
      if (isPlatform) sessionStorage.setItem(STORAGE_KEY, id);
      setRevision((r) => r + 1);
    },
    [isPlatform],
  );

  const bumpRevision = useCallback(() => setRevision((r) => r + 1), []);

  const value = useMemo(
    () => ({ tenantId, setTenantId, isPlatform, revision, bumpRevision }),
    [tenantId, setTenantId, isPlatform, revision, bumpRevision],
  );

  return <TenantScopeContext.Provider value={value}>{children}</TenantScopeContext.Provider>;
}

export function useTenantScope(): TenantScopeValue {
  const ctx = useContext(TenantScopeContext);
  if (!ctx) {
    return {
      tenantId: "default",
      setTenantId: () => undefined,
      isPlatform: false,
      revision: 0,
      bumpRevision: () => undefined,
    };
  }
  return ctx;
}