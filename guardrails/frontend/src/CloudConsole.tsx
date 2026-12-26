import { useState, type FormEvent } from "react";

type Signup = {
  org_id: string;
  project_id: string;
  api_key: string;
  residency: string;
  profile: string;
};

export function CloudConsole() {
  const [name, setName] = useState("My team");
  const [email, setEmail] = useState("");
  const [residency, setResidency] = useState("br");
  const [apiKey, setApiKey] = useState("");
  const [signup, setSignup] = useState<Signup | null>(null);
  const [profile, setProfile] = useState("lgpd");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function onSignup(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/v1/orgs", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name, email, residency }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail || "Sign-up failed");
      setSignup(body);
      setApiKey(body.api_key);
      setProfile(body.profile);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-up failed");
    } finally {
      setBusy(false);
    }
  }

  async function onProfile(next: string) {
    setProfile(next);
    if (!apiKey) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/v1/project/profile", {
        method: "PUT",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({ profile: next }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail || "Failed to save profile");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save profile");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <section className="rounded-2xl border border-[var(--line)] bg-[var(--panel)]/90 p-5 md:p-6">
        <h2 className="font-display mb-2 text-2xl font-semibold">Create organization</h2>
        <p className="mb-4 text-sm text-[var(--muted)]">
          Creates an organization, default project, and an API key. The key is shown once. Prompt text is not stored.
        </p>
        <form className="space-y-3" onSubmit={onSignup}>
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Team name"
            className="w-full rounded-xl border border-[var(--line)] bg-[var(--ink)] px-3 py-2"
          />
          <input
            required
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="email@example.com"
            className="w-full rounded-xl border border-[var(--line)] bg-[var(--ink)] px-3 py-2"
          />
          <select
            value={residency}
            onChange={(e) => setResidency(e.target.value)}
            className="w-full rounded-xl border border-[var(--line)] bg-[var(--ink)] px-3 py-2"
          >
            <option value="br">br</option>
            <option value="eu">eu</option>
            <option value="us">us</option>
          </select>
          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-xl bg-[var(--leaf)] px-4 py-3 text-sm font-semibold text-[#102014]"
          >
            {busy ? "Creating…" : "Create organization"}
          </button>
        </form>
        {signup ? (
          <div className="mt-4 rounded-xl border border-[var(--leaf)]/40 bg-[var(--ink)] p-3 text-sm">
            <div className="text-[var(--muted)]">Save this key. It will not be shown again.</div>
            <code className="mt-2 block break-all text-[var(--leaf-soft)]">{signup.api_key}</code>
            <dl className="mt-3 space-y-1 text-xs text-[var(--muted)]">
              <div>
                org: <span className="text-[var(--sand)]">{signup.org_id}</span>
              </div>
              <div>
                project: <span className="text-[var(--sand)]">{signup.project_id}</span>
              </div>
              <div>
                residency: <span className="text-[var(--sand)]">{signup.residency}</span>
              </div>
            </dl>
          </div>
        ) : null}
      </section>
      <section className="rounded-2xl border border-[var(--line)] bg-[var(--panel)]/90 p-5 md:p-6">
        <h2 className="font-display mb-2 text-2xl font-semibold">Project profile</h2>
        <label className="mb-2 block text-sm text-[var(--muted)]">API key</label>
        <input
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          className="mb-3 w-full rounded-xl border border-[var(--line)] bg-[var(--ink)] px-3 py-2"
          placeholder="caju_live_…"
        />
        <label className="mb-2 block text-sm text-[var(--muted)]">Guardrail profile</label>
        <select
          value={profile}
          onChange={(e) => void onProfile(e.target.value)}
          className="mb-3 w-full rounded-xl border border-[var(--line)] bg-[var(--ink)] px-3 py-2"
        >
          <option value="lgpd">lgpd</option>
          <option value="gdpr">gdpr</option>
          <option value="strict">strict</option>
        </select>
        {error ? <p className="mt-3 text-sm text-[var(--cashew)]">{error}</p> : null}
      </section>
    </div>
  );
}