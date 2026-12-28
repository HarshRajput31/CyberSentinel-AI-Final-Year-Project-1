// Canonical security severity levels and their design tokens (CSS variable names).
// Used by SeverityBadge and any future finding/alert views. Do NOT invent values —
// severity always comes from backend data once the SIEM (Phase 03) exists.

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

// Maps to CSS custom properties defined in styles/theme.css (light + dark aware).
export const SEVERITY_VAR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as string[]).includes(value);
}
