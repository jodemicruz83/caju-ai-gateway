import type { GuardrailMeta } from "../api";
import { PlatformManagedEnginePage } from "./PlatformManagedEnginePage";

export function EngineNemo({ meta, onMetaNeeded }: { meta: GuardrailMeta | null; onMetaNeeded: () => void }) {
  return (
    <PlatformManagedEnginePage
      title="NVIDIA NeMo Guardrails"
      subtitle="IORails v0.25+ via Checks API (POST /v1/checks) or OpenAI/LiteLLM gateway."
      featureId="nemo_guardrails"
      providerId="nemo_guardrails"
      meta={meta}
      onMetaNeeded={onMetaNeeded}
      docsNote={
        <>
          Bearer tokens are read from a <b>named environment variable</b> on the server (
          <span className="mono">auth_header_env</span>). Never paste API keys into the UI.
        </>
      }
    />
  );
}