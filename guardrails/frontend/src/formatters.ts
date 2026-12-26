export function formatRole(role: string): string {
  switch (role) {
    case "tenant_admin":
      return "Tenant admin";
    case "platform_admin":
      return "Platform admin";
    case "tenant_app":
      return "Tenant app";
    default:
      return role.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }
}

export function formatProfile(profile: string): string {
  if (!profile || profile === "—") return profile;
  const map: Record<string, string> = {
    lgpd: "LGPD",
    gdpr: "GDPR",
    strict: "Strict",
    default: "Default",
  };
  return map[profile.toLowerCase()] ?? profile.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatDataRegime(regime: string): string {
  switch (regime) {
    case "both":
      return "LGPD + GDPR (Both)";
    case "lgpd":
      return "LGPD";
    case "gdpr":
      return "GDPR";
    default:
      return regime;
  }
}

export function formatCategoryLabel(category: string): string {
  const map: Record<string, string> = {
    security: "Security",
    protection: "Protection",
    pipeline: "Pipeline",
    owasp: "OWASP",
    lgpd: "LGPD",
    integrations: "Integrations",
    observability: "Observability",
    other: "Other",
  };
  return map[category.toLowerCase()] ?? category.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatMeasuredAt(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" });
}

export function catalogStatusPill(status: string): { label: string; className: string } {
  const s = status.toLowerCase();
  if (s.includes("out of band")) {
    return { label: "Out of band", className: "tag" };
  }
  if (s.includes("partial")) {
    return { label: "Partially covered", className: "tag tag-amber" };
  }
  if (s.includes("covered") && !s.includes("not")) {
    return { label: "Covered", className: "tag tag-primary" };
  }
  if (s.includes("not covered")) {
    return { label: "Not covered", className: "tag tag-red" };
  }
  return { label: status, className: "tag" };
}