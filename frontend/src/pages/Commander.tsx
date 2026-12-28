import { PlannedPage } from "./PlannedPage";

export function Commander() {
  return (
    <PlannedPage
      title="AI Commander Workspace"
      subtitle="Submit an item; the Commander (A1) routes it to the right analyst agent."
      summary="The AI Commander (A1) and specialist agents (A2–A6) are not implemented yet. This workspace will let you submit an email, URL, artifact or alert and view an explainable finding."
      phase="Phase 04+ (agents, SVC-LLM gateway)"
      willDo={[
        "Submit email / URL / artifact / alert for analysis",
        "Routed deterministic verdict + LLM rationale (explainable)",
        "Evidence trail and confidence for every finding",
      ]}
    />
  );
}
