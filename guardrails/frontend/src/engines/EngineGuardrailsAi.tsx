import type { GuardrailMeta } from "../api";
import { PlatformManagedEnginePage } from "./PlatformManagedEnginePage";

export function EngineGuardrailsAi({ meta, onMetaNeeded }: { meta: GuardrailMeta | null; onMetaNeeded: () => void }) {
  return (
    <PlatformManagedEnginePage
      title="Guardrails AI"
      subtitle="Self-hosted guardrails-api with local PyPI validators (guardrails-ai-*)."
      featureId="guardrails_ai"
      providerId="guardrails_ai"
      meta={meta}
      onMetaNeeded={onMetaNeeded}
      docsNote={
        <>
          Validate via <span className="mono">/guards/&lt;guard_name&gt;/validate</span> or OpenAI proxy mode. Map{" "}
          <span className="mono">on_fail</span> to block, mask, or audit-only behavior.
        </>
      }
    />
  );
}