import type { ReactNode } from "react";

// Meaningful empty state. `variant` distinguishes "nothing here yet" from
// "this feature has no backend yet" so we never imply missing data is an error.
export function EmptyState({
  title,
  message,
  variant = "empty",
  action,
}: {
  title: string;
  message?: ReactNode;
  variant?: "empty" | "planned" | "unavailable";
  action?: ReactNode;
}) {
  const icon = variant === "planned" ? "🧭" : variant === "unavailable" ? "🚧" : "📭";
  return (
    <div className={`empty-state empty-${variant}`} role="note">
      <div className="empty-icon" aria-hidden="true">
        {icon}
      </div>
      <h3 className="empty-title">{title}</h3>
      {message && <p className="empty-message">{message}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}
