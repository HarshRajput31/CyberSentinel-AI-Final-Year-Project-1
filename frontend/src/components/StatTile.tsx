import type { ReactNode } from "react";

type Tone = "default" | "good" | "warn" | "bad";

export function StatTile({
  label,
  value,
  sub,
  tone = "default",
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: Tone;
}) {
  return (
    <div className="stat-tile">
      <div className="stat-tile-label">{label}</div>
      <div className={`stat-tile-value tone-${tone}`}>{value}</div>
      {sub !== undefined && <div className="stat-tile-sub">{sub}</div>}
    </div>
  );
}
