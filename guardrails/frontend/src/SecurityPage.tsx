import { useCallback, useEffect, useState } from "react";
import { fetchAuthMe, type AuthMe, type SessionInfo } from "./api";
import { apiFetch, signOut } from "./auth";
import { formatRole } from "./formatters";
import { Icon, PageShell } from "./ui";

type Props = { session: SessionInfo };

function parseAuthError(res: Response, fallback: string): Promise<string> {
  return res
    .json()
    .then((b: { detail?: unknown }) => {
      if (typeof b.detail === "string") return b.detail;
      return fallback;
    })
    .catch(() => fallback);
}

export function SecurityPage({ session }: Props) {
  const [me, setMe] = useState<AuthMe | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setMe(await fetchAuthMe());
      setLoadError(null);
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Could not load security settings");
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  return (
    <PageShell
      title="Security"
      subtitle="Manage your portal session, password, and two-factor recovery codes."
    >
      {loadError ? <div className="alert alert-error">{loadError}</div> : null}

      <SessionCard session={session} me={me} onSignOut={() => void signOut()} />

      <ChangePasswordCard />

      <RecoveryCodesCard />
    </PageShell>
  );
}

function SessionCard({
  session,
  me,
  onSignOut,
}: {
  session: SessionInfo;
  me: AuthMe | null;
  onSignOut: () => void;
}) {
  const email = me?.email ?? session.email ?? "—";
  const tenant = me?.tenant_name ?? session.tenant_name ?? me?.tenant_id ?? session.tenant_id ?? "—";
  const role = formatRole(me?.role ?? session.role);
  const mfaOn = me?.mfa_enabled ?? false;

  return (
    <section className="card card-pad">
      <h2 className="text-sm font-semibold text-slate-900 mb-3">Session &amp; 2FA status</h2>
      <dl className="grid gap-3 sm:grid-cols-2 text-sm m-0">
        <DetailRow label="Email" value={email} />
        <DetailRow label="Role" value={role} />
        <DetailRow label="Tenant" value={tenant} />
        <div>
          <dt className="text-slate-500 font-medium">Two-factor (TOTP)</dt>
          <dd className="mt-1 m-0">
            <span className={mfaOn ? "tag tag-primary" : "tag tag-amber"}>
              {mfaOn ? "Active" : "Not enrolled"}
            </span>
          </dd>
        </div>
      </dl>
      <div className="mt-4 pt-4 border-t border-slate-100">
        <button type="button" className="btn" onClick={onSignOut}>
          Sign out
        </button>
      </div>
    </section>
  );
}

function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-500 font-medium">{label}</dt>
      <dd className="mt-1 m-0 text-slate-900 break-all">{value}</dd>
    </div>
  );
}

function ChangePasswordCard() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setSuccess(null);
    try {
      const res = await apiFetch("/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: current,
          new_password: next,
          confirm_password: confirm,
        }),
      });
      if (!res.ok) {
        throw new Error(await parseAuthError(res, "Could not update password."));
      }
      setCurrent("");
      setNext("");
      setConfirm("");
      setSuccess("Password updated successfully.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update password.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card card-pad-lg">
      <h2 className="text-sm font-semibold text-slate-900 mb-1">Change password</h2>
      <p className="hint mb-4 m-0">Minimum 12 characters. Requires your current password.</p>
      <form className="flex flex-col gap-4 max-w-md" onSubmit={(e) => void submit(e)}>
        <Field label="Current password" id="pw-current">
          <input
            id="pw-current"
            type="password"
            className="input"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="New password" id="pw-new">
          <input
            id="pw-new"
            type="password"
            className="input"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
        <Field label="Confirm new password" id="pw-confirm">
          <input
            id="pw-confirm"
            type="password"
            className="input"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </Field>
        {error ? (
          <div role="alert" className="alert alert-error">
            {error}
          </div>
        ) : null}
        {success ? (
          <div role="status" className="alert alert-info">
            {success}
          </div>
        ) : null}
        <button type="submit" className="btn btn-primary w-fit" disabled={busy || !current || !next || !confirm}>
          {busy ? "Updating…" : "Update password"}
        </button>
      </form>
    </section>
  );
}

function RecoveryCodesCard() {
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copyHint, setCopyHint] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function regenerate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setCodes(null);
    try {
      const res = await apiFetch("/api/auth/2fa/recovery-codes/regenerate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password, totp_code: totp.replace(/\s/g, "") }),
      });
      if (!res.ok) {
        throw new Error(await parseAuthError(res, "Could not regenerate recovery codes."));
      }
      const data = (await res.json()) as { recovery_codes: string[] };
      setCodes(data.recovery_codes);
      setPassword("");
      setTotp("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not regenerate recovery codes.");
    } finally {
      setBusy(false);
    }
  }

  async function copyAll() {
    if (!codes?.length) return;
    try {
      await navigator.clipboard?.writeText(codes.join("\n"));
      setCopyHint("Copied to clipboard");
      window.setTimeout(() => setCopyHint(null), 2000);
    } catch {
      setCopyHint("Copy failed");
    }
  }

  return (
    <section className="card card-pad-lg">
      <h2 className="text-sm font-semibold text-slate-900 mb-1">Two-factor recovery codes</h2>
      <p className="hint mb-4 m-0">
        Regenerating creates 10 new codes and invalidates previous recovery codes. Requires your password and a current
        authenticator code.
      </p>
      {codes ? (
        <div className="flex flex-col gap-4">
          <p className="text-sm font-medium text-slate-700 m-0" role="status">
            New recovery codes — save them now; they will not be shown again.
          </p>
          <ol className="auth-recovery-grid max-w-lg">
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ol>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="btn btn-primary" onClick={() => void copyAll()}>
              <Icon name="copy" size={15} /> Copy all codes
            </button>
            {copyHint ? <span className="hint">{copyHint}</span> : null}
          </div>
        </div>
      ) : (
        <form className="flex flex-col gap-4 max-w-md" onSubmit={(e) => void regenerate(e)}>
          <Field label="Password" id="rc-password">
            <input
              id="rc-password"
              type="password"
              className="input"
              autoComplete="current-password"
              placeholder="Current password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          <Field label="Authenticator code" id="rc-totp">
            <input
              id="rc-totp"
              type="text"
              className="input"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="6-digit authenticator code"
              value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
            />
          </Field>
          {error ? (
            <div role="alert" className="alert alert-error">
              {error}
            </div>
          ) : null}
          <button type="submit" className="btn btn-primary w-fit" disabled={busy || !password || totp.length < 6}>
            {busy ? "Working…" : "Regenerate recovery codes"}
          </button>
        </form>
      )}
    </section>
  );
}

function Field({ label, id, children }: { label: string; id: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <label className="text-sm font-medium text-slate-700" htmlFor={id}>
        {label}
      </label>
      {children}
    </div>
  );
}