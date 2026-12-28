import { SEVERITY_LABEL, SEVERITY_VAR, type Severity } from "../lib/severity";

// Renders a severity chip using the canonical severity color tokens. The color is a
// background tint plus a solid dot so it is not conveyed by color alone (accessibility).
export function SeverityBadge({ severity }: { severity: Severity }) {
  const color = SEVERITY_VAR[severity];
  return (
    <span className="sev-badge" style={{ borderColor: color }}>
      <span className="sev-dot" style={{ background: color }} aria-hidden="true" />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
