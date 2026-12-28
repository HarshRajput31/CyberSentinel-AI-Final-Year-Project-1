import { useAuth } from "../auth/AuthProvider";
import { useTheme } from "../theme/ThemeProvider";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { Badge } from "../components/Badge";

export function Settings() {
  const { user } = useAuth();
  const { theme, setTheme } = useTheme();

  return (
    <div>
      <PageHeader title="Settings" subtitle="Appearance and account." />

      <Card title="Appearance">
        <div className="setting-row">
          <div>
            <strong>Theme</strong>
            <p className="muted small">Choose light or dark. Your choice is saved on this device.</p>
          </div>
          <div className="theme-choices" role="group" aria-label="Theme">
            <Button
              variant={theme === "light" ? "primary" : "secondary"}
              onClick={() => setTheme("light")}
              aria-pressed={theme === "light"}
            >
              ☀️ Light
            </Button>
            <Button
              variant={theme === "dark" ? "primary" : "secondary"}
              onClick={() => setTheme("dark")}
              aria-pressed={theme === "dark"}
            >
              🌙 Dark
            </Button>
          </div>
        </div>
      </Card>

      <Card title="Account">
        {user && (
          <dl className="defs">
            <div>
              <dt>Username</dt>
              <dd>{user.username}</dd>
            </div>
            <div>
              <dt>Role</dt>
              <dd>
                <Badge tone={user.role === "admin" ? "danger" : user.role === "analyst" ? "info" : "neutral"}>
                  {user.role}
                </Badge>
              </dd>
            </div>
            <div>
              <dt>Email</dt>
              <dd>{user.email ?? "—"}</dd>
            </div>
            <div>
              <dt>Permissions</dt>
              <dd className="muted small">{user.permissions.join(", ")}</dd>
            </div>
          </dl>
        )}
      </Card>
    </div>
  );
}
