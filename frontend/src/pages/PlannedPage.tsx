import type { ReactNode } from "react";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { Card } from "../components/Card";

// Honest placeholder for features whose backend does not exist yet. It never shows
// fabricated metrics — only what the feature WILL do and which phase delivers it.
export function PlannedPage({
  title,
  subtitle,
  variant = "planned",
  summary,
  phase,
  willDo,
}: {
  title: string;
  subtitle?: string;
  variant?: "planned" | "unavailable";
  summary: ReactNode;
  phase?: string;
  willDo?: string[];
}) {
  return (
    <div>
      <PageHeader title={title} subtitle={subtitle} />
      <Card>
        <EmptyState
          title={variant === "planned" ? "Planned — not yet available" : "Currently unavailable"}
          variant={variant}
          message={summary}
        />
        {willDo && willDo.length > 0 && (
          <div className="planned-detail">
            <h4>What this will provide</h4>
            <ul>
              {willDo.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
            {phase && <p className="muted small">Scheduled for: {phase}</p>}
          </div>
        )}
      </Card>
    </div>
  );
}
