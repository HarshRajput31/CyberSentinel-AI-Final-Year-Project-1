import { useAuth } from "../auth/AuthProvider";
import { ThemeToggle } from "../components/ThemeToggle";
import { Button } from "../components/Button";

export function Topbar({ onToggleSidebar }: { onToggleSidebar: () => void }) {
  const { user, logout } = useAuth();
  return (
    <header className="topbar">
      <button
        className="btn btn-ghost sidebar-toggle"
        onClick={onToggleSidebar}
        aria-label="Toggle navigation"
        aria-controls="app-sidebar"
      >
        ☰
      </button>
      <span className="topbar-env">Security Operations</span>
      <span className="spacer" />
      <ThemeToggle />
      {user && (
        <span className="topbar-user">
          <span className="topbar-username">{user.username}</span>
          <span className={`role-chip role-${user.role}`}>{user.role}</span>
        </span>
      )}
      <Button variant="ghost" onClick={() => void logout()}>
        Sign out
      </Button>
    </header>
  );
}
