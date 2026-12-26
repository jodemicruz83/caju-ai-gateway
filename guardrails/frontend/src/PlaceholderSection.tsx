export function PlaceholderSection({ title }: { title: string }) {
  return (
    <section className="rounded-2xl border border-dashed border-[var(--line)] bg-white/60 px-8 py-16 text-center">
      <h2 className="font-display text-2xl font-semibold text-[var(--sand)]">{title}</h2>
      <p className="mt-2 text-sm text-[var(--muted)]">This section is not available yet.</p>
    </section>
  );
}