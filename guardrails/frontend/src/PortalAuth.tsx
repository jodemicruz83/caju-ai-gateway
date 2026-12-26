import { useCallback, useEffect, useId, useRef, useState } from "react";
import QRCode from "qrcode";
import {
  apiFetch,
  clearUnauthorizedHandler,
  onUnauthorized,
  setCsrfToken,
  setSessionWasActive,
  signOut,
} from "./auth";
import { fetchAuthMe, type AuthMe, type SessionInfo } from "./api";
import brandMark from "./assets/caju-brand-mark.png";

type Props = { children: (session: SessionInfo) => React.ReactNode };

type View =
  | "loading"
  | "login"
  | "password"
  | "mfa_verify"
  | "mfa_setup_1"
  | "mfa_setup_2";

function AlertIcon() {
  return (
    <svg className="auth-alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
      <path
        fillRule="evenodd"
        d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 6a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 6zm0 9a1 1 0 100-2 1 1 0 000 2z"
        clipRule="evenodd"
      />
    </svg>
  );
}

function AuthErrorAlert({ id, children }: { id?: string; children: React.ReactNode }) {
  return (
    <div id={id} className="auth-alert" role="alert">
      <AlertIcon />
      <span>{children}</span>
    </div>
  );
}

function Wordmark() {
  return (
    <div className="auth-brand">
      <img src={brandMark} width={48} height={48} alt="Caju Guardrails" />
      <span>Caju Guardrails</span>
    </div>
  );
}

function PasswordField({
  label,
  value,
  onChange,
  autoComplete,
  invalid,
  describedBy,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  invalid?: boolean;
  describedBy?: string;
}) {
  const [show, setShow] = useState(false);
  const inputId = useId();

  return (
    <div className="auth-field">
      <label className="auth-label" htmlFor={inputId}>
        {label}
      </label>
      <div className="password-wrap">
        <input
          id={inputId}
          type={show ? "text" : "password"}
          autoComplete={autoComplete}
          className="auth-input"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={invalid || undefined}
          aria-describedby={describedBy}
        />
        <button
          type="button"
          className="password-toggle"
          aria-label={show ? "Hide password" : "Show password"}
          aria-pressed={show}
          onClick={() => setShow((s) => !s)}
        >
          {show ? "Hide" : "Show"}
        </button>
      </div>
    </div>
  );
}

function authMeToSession(me: AuthMe): SessionInfo {
  return {
    role: me.role,
    tenant_id: me.tenant_id,
    tenant_name: me.tenant_name,
    key_prefix: me.email?.split("@")[0]?.slice(0, 8) ?? "",
    email: me.email,
  };
}

function stageToView(stage: string | undefined, pendingRecovery: boolean): View {
  if (pendingRecovery) return "mfa_setup_2";
  if (stage === "password_change_required") return "password";
  if (stage === "mfa_setup_required") return "mfa_setup_1";
  if (stage === "mfa_pending") return "mfa_verify";
  if (stage === "active") return "loading";
  return "login";
}

export function PortalAuth({ children }: Props) {
  const [view, setView] = useState<View>("loading");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [me, setMe] = useState<AuthMe | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingRecovery, setPendingRecovery] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const focusHeading = useCallback(() => {
    requestAnimationFrame(() => headingRef.current?.focus());
  }, []);

  const loadMe = useCallback(async () => {
    try {
      const m = await fetchAuthMe();
      setMe(m);
      setCsrfToken(m.csrf_token);
      if (m.stage === "active" && !pendingRecovery) {
        setSession(authMeToSession(m));
        setView("loading");
        return;
      }
      setSession(null);
      setView(stageToView(m.stage, pendingRecovery));
    } catch {
      setMe(null);
      setSession(null);
      setCsrfToken(null);
      setError(null);
      setView("login");
    }
  }, [pendingRecovery]);

  useEffect(() => {
    setSessionWasActive(!!session);
  }, [session]);

  useEffect(() => {
    onUnauthorized(() => {
      setCsrfToken(null);
      setSession(null);
      setMe(null);
      setSessionWasActive(false);
      setError("Your session expired. Sign in again.");
      setView("login");
    });
    void loadMe();
    return () => clearUnauthorizedHandler();
  }, [loadMe]);

  useEffect(() => {
    const titles: Record<View, string> = {
      loading: "Caju Guardrails",
      login: "Sign in — Caju Guardrails",
      password: "Change password — Caju Guardrails",
      mfa_verify: "Two-factor verification — Caju Guardrails",
      mfa_setup_1: "Set up two-factor authentication — Caju Guardrails",
      mfa_setup_2: "Save your recovery codes — Caju Guardrails",
    };
    document.title = titles[view] ?? "Caju Guardrails";
    if (view !== "loading") focusHeading();
  }, [view, focusHeading]);

  if (view === "loading" && session) {
    return <>{children(session)}</>;
  }

  return (
    <div className="auth-gate">
      <div className="auth-shell">
        <Wordmark />
        {view === "login" ? (
          <LoginCard
            headingRef={headingRef}
            error={error}
            busy={busy}
            onSubmit={async (email, password) => {
              setBusy(true);
              setError(null);
              try {
                const res = await apiFetch("/api/auth/login", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ email, password }),
                });
                if (!res.ok) {
                  const body = await res.json().catch(() => ({}));
                  throw new Error((body as { detail?: string }).detail ?? "Invalid email or password.");
                }
                const data = (await res.json()) as AuthMe;
                setMe(data);
                setCsrfToken(data.csrf_token);
                setError(null);
                if (data.stage === "active") {
                  setSession(authMeToSession(data));
                } else {
                  setView(stageToView(data.stage, false));
                }
              } catch (e) {
                setError(e instanceof Error ? e.message : "Invalid email or password.");
              } finally {
                setBusy(false);
              }
            }}
          />
        ) : null}
        {view === "password" && me ? (
          <PasswordChangeCard headingRef={headingRef} busy={busy} error={error} onDone={loadMe} />
        ) : null}
        {view === "mfa_verify" && me ? (
          <MfaVerifyCard headingRef={headingRef} busy={busy} error={error} onDone={loadMe} onBack={() => void signOut()} />
        ) : null}
        {view === "mfa_setup_1" && me ? (
          <MfaSetupStep1
            headingRef={headingRef}
            email={me.email}
            busy={busy}
            error={error}
            onConfirmed={(codes) => {
              setRecoveryCodes(codes);
              setPendingRecovery(true);
              setView("mfa_setup_2");
            }}
          />
        ) : null}
        {view === "mfa_setup_2" && me ? (
          <MfaSetupStep2
            headingRef={headingRef}
            email={me.email}
            codes={recoveryCodes}
            onContinue={() => {
              setPendingRecovery(false);
              void loadMe();
            }}
          />
        ) : null}
        {view === "loading" && !session ? <p className="auth-loading">Loading…</p> : null}
      </div>
    </div>
  );
}

function LoginCard({
  headingRef,
  error,
  busy,
  onSubmit,
}: {
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  error: string | null;
  busy: boolean;
  onSubmit: (email: string, password: string) => Promise<void>;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const errId = useId();
  const emailId = useId();

  return (
    <div className="auth-card">
      <h1 ref={headingRef} className="auth-title page-title" tabIndex={-1}>
        Sign in to Caju Guardrails
      </h1>
      <form
        className="auth-form"
        onSubmit={(e) => {
          e.preventDefault();
          void onSubmit(email, password);
        }}
      >
        {error ? <AuthErrorAlert id={errId}>{error}</AuthErrorAlert> : null}
        <div className="auth-field">
          <label className="auth-label" htmlFor={emailId}>
            Email
          </label>
          <input
            id={emailId}
            type="email"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            inputMode="email"
            className="auth-input"
            value={email}
            onChange={(ev) => setEmail(ev.target.value)}
            aria-invalid={!!error}
            aria-describedby={error ? errId : undefined}
          />
        </div>
        <PasswordField
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="current-password"
          invalid={!!error}
          describedBy={error ? errId : undefined}
        />
        <button type="submit" className="auth-btn-primary" disabled={busy} aria-busy={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </div>
  );
}

function PasswordChangeCard({
  headingRef,
  busy,
  error,
  onDone,
}: {
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  busy: boolean;
  error: string | null;
  onDone: () => Promise<void>;
}) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const errId = useId();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLocalError(null);
    try {
      const res = await apiFetch("/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: current, new_password: next, confirm_password: confirm }),
      });
      if (!res.ok) throw new Error((await res.json()).detail ?? "Could not update password.");
      await onDone();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Could not update password.");
    }
  }

  const msg = localError ?? error;
  return (
    <div className="auth-card">
      <h1 ref={headingRef} className="auth-title page-title" tabIndex={-1}>
        Update your password
      </h1>
      <form className="auth-form" onSubmit={(e) => void submit(e)}>
        {msg ? <AuthErrorAlert id={errId}>{msg}</AuthErrorAlert> : null}
        <PasswordField
          label="Current password"
          value={current}
          onChange={setCurrent}
          autoComplete="current-password"
          invalid={!!msg}
          describedBy={msg ? errId : undefined}
        />
        <PasswordField label="New password" value={next} onChange={setNext} autoComplete="new-password" />
        <PasswordField label="Confirm new password" value={confirm} onChange={setConfirm} autoComplete="new-password" />
        <button type="submit" className="auth-btn-primary" disabled={busy}>
          Update password
        </button>
      </form>
    </div>
  );
}

function MfaVerifyCard({
  headingRef,
  busy,
  error,
  onDone,
  onBack,
}: {
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  busy: boolean;
  error: string | null;
  onDone: () => Promise<void>;
  onBack: () => void;
}) {
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const errId = useId();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLocalError(null);
    const cleaned = code.replace(/[\s-]/g, "");
    const res = await apiFetch("/api/auth/2fa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: cleaned, use_recovery: useRecovery }),
    });
    if (!res.ok) {
      setLocalError("Invalid authentication code.");
      return;
    }
    const data = (await res.json()) as { csrf_token?: string };
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    await onDone();
  }

  const msg = localError ?? error;
  return (
    <div className="auth-card">
      <h1 ref={headingRef} className="auth-title page-title" tabIndex={-1}>
        Two-factor verification
      </h1>
      <form className="auth-form" onSubmit={(e) => void submit(e)}>
        {msg ? <AuthErrorAlert id={errId}>{msg}</AuthErrorAlert> : null}
        {!useRecovery ? (
          <input
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]*"
            maxLength={6}
            className="auth-input auth-input--mono auth-input--totp"
            aria-label="6-digit authentication code"
            aria-invalid={!!msg}
            aria-describedby={msg ? errId : undefined}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            onPaste={(e) => {
              const t = e.clipboardData.getData("text").replace(/[\s-]/g, "").replace(/\D/g, "").slice(0, 6);
              setCode(t);
              e.preventDefault();
            }}
          />
        ) : (
          <input
            type="text"
            autoComplete="off"
            className="auth-input auth-input--mono"
            placeholder="XXXX-XXXX"
            aria-invalid={!!msg}
            aria-describedby={msg ? errId : undefined}
            value={code}
            onChange={(e) => setCode(e.target.value.toUpperCase())}
          />
        )}
        <button type="submit" className="auth-btn-primary" disabled={busy} aria-busy={busy}>
          Verify
        </button>
        <button
          type="button"
          className="auth-link"
          onClick={() => {
            setUseRecovery((u) => !u);
            setCode("");
          }}
        >
          {useRecovery ? "Use an authenticator code instead" : "Use a recovery code instead"}
        </button>
        <button type="button" className="auth-link" onClick={onBack}>
          Back to sign in
        </button>
      </form>
    </div>
  );
}

function MfaSetupStep1({
  headingRef,
  email,
  busy,
  error,
  onConfirmed,
}: {
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  email: string;
  busy: boolean;
  error: string | null;
  onConfirmed: (codes: string[]) => void;
}) {
  const [setup, setSetup] = useState<{ otpauth_uri: string; secret_grouped: string } | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [copied, setCopied] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const liveId = useId();
  const errId = useId();
  const totpId = useId();

  useEffect(() => {
    void (async () => {
      const res = await apiFetch("/api/auth/2fa/setup", { method: "POST" });
      if (!res.ok) return;
      const data = (await res.json()) as { otpauth_uri: string; secret_grouped: string };
      setSetup(data);
      const url = await QRCode.toDataURL(data.otpauth_uri, { margin: 1, width: 200 });
      setQrUrl(url);
    })();
  }, []);

  async function confirm(e: React.FormEvent) {
    e.preventDefault();
    setLocalError(null);
    const res = await apiFetch("/api/auth/2fa/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code.replace(/[\s-]/g, "") }),
    });
    if (!res.ok) {
      setLocalError("Invalid authentication code.");
      return;
    }
    const data = (await res.json()) as { recovery_codes: string[]; csrf_token?: string };
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    onConfirmed(data.recovery_codes);
  }

  const msg = localError ?? error;

  return (
    <div className="auth-card">
      <h1 ref={headingRef} className="auth-title auth-title--with-sub page-title" tabIndex={-1}>
        Set up two-factor authentication
      </h1>
      <p className="auth-subtitle">Step 1 of 2 · {email}</p>
      <form className="auth-form" onSubmit={(e) => void confirm(e)}>
        {msg ? <AuthErrorAlert id={errId}>{msg}</AuthErrorAlert> : null}
        {qrUrl ? (
          <div className="auth-qr-wrap">
            <img
              src={qrUrl}
              width={200}
              height={200}
              alt="QR code to set up two-factor authentication for Caju Guardrails in your authenticator app. Use the manual setup key below if you cannot scan it."
            />
          </div>
        ) : null}
        {setup ? (
          <div className="auth-secret-block">
            <code>{setup.secret_grouped}</code>
            <button
              type="button"
              className="auth-link auth-link--inline"
              onClick={() => {
                void navigator.clipboard.writeText(setup.secret_grouped.replace(/\s/g, ""));
                setCopied(true);
                window.setTimeout(() => setCopied(false), 2000);
              }}
            >
              {copied ? "Copied" : "Copy key"}
            </button>
            <span id={liveId} className="sr-only" aria-live="polite">
              {copied ? "Key copied" : ""}
            </span>
          </div>
        ) : null}
        <div className="auth-field">
          <label className="auth-label" htmlFor={totpId}>
            6-digit code
          </label>
          <input
            id={totpId}
            type="text"
            inputMode="numeric"
            maxLength={6}
            className="auth-input auth-input--mono auth-input--totp"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            aria-invalid={!!msg}
            aria-describedby={msg ? errId : undefined}
          />
        </div>
        <button type="submit" className="auth-btn-primary" disabled={busy} aria-busy={busy}>
          Verify and continue
        </button>
      </form>
    </div>
  );
}

function MfaSetupStep2({
  headingRef,
  email,
  codes,
  onContinue,
}: {
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  email: string;
  codes: string[];
  onContinue: () => void;
}) {
  const [ack, setAck] = useState(false);
  const [copied, setCopied] = useState(false);
  const liveId = useId();

  function download() {
    const date = new Date().toISOString().slice(0, 10);
    const text = `Caju Guardrails recovery codes\nAccount: ${email}\nDate: ${date}\n\n${codes.join("\n")}\n`;
    const blob = new Blob([text], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "caju-guardrails-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <div className="auth-card">
      <h1 ref={headingRef} className="auth-title page-title" tabIndex={-1}>
        Save your recovery codes
      </h1>
      <div className="auth-form">
        <div className="auth-note" role="note">
          <span aria-hidden="true">⚠</span>
          <span>These recovery codes are shown only once. Store them securely.</span>
        </div>
        <ol className="auth-recovery-grid">
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ol>
        <div className="auth-actions-row">
          <button
            type="button"
            className="auth-link auth-link--inline"
            onClick={() => {
              void navigator.clipboard.writeText(codes.join("\n"));
              setCopied(true);
            }}
          >
            Copy all
          </button>
          <button type="button" className="auth-link auth-link--inline" onClick={download}>
            Download .txt
          </button>
          <span id={liveId} aria-live="polite" className="sr-only">
            {copied ? "Recovery codes copied" : ""}
          </span>
        </div>
        <label className="auth-check-row">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
          I have saved these recovery codes in a safe place.
        </label>
        <button type="button" className="auth-btn-primary" disabled={!ack} onClick={onContinue}>
          Continue to Caju Guardrails
        </button>
      </div>
    </div>
  );
}