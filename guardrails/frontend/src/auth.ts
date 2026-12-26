let csrfToken: string | null = null;

let unauthorizedHandler: (() => void) | null = null;
let sessionWasActive = false;

/** True only while the portal has a fully authenticated session (post-login app shell). */
export function setSessionWasActive(active: boolean) {
  sessionWasActive = active;
}

const LEGACY_KEY = "caju_tenant_admin_api_key";
try {
  sessionStorage.removeItem(LEGACY_KEY);
  localStorage.removeItem(LEGACY_KEY);
} catch {
  /* ignore */
}

export function setCsrfToken(token: string | null) {
  csrfToken = token;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function onUnauthorized(handler: () => void) {
  unauthorizedHandler = handler;
}

export function clearUnauthorizedHandler() {
  unauthorizedHandler = null;
}

export async function signOut(): Promise<void> {
  try {
    await apiFetch("/api/auth/logout", { method: "POST" });
  } catch {
    /* session may already be gone */
  }
  setCsrfToken(null);
  clearUnauthorizedHandler();
  window.location.reload();
}

export function authHeaders(extra?: HeadersInit): HeadersInit {
  const base: Record<string, string> = {};
  if (csrfToken) {
    base["X-CSRF-Token"] = csrfToken;
  }
  return { ...base, ...(extra as Record<string, string> | undefined) };
}

export async function apiFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? "GET").toUpperCase();
  const merged: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (csrfToken && method !== "GET" && method !== "HEAD") {
    merged["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch(input, {
    ...init,
    headers: merged,
    credentials: "include",
  });
  if ((res.status === 401 || res.status === 403) && sessionWasActive) {
    unauthorizedHandler?.();
  }
  return res;
}