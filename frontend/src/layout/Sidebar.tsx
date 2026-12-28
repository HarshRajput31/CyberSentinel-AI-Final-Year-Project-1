import { NavLink } from "react-router-dom";
import { NAV } from "./nav";
import { useAuth } from "../auth/AuthProvider";
import { hasRole } from "../lib/roles";

export function Sidebar({ open, onNavigate }: { open: boolean; onNavigate: () => void }) {
  const { user } = useAuth();

  return (
    <nav
      id="app-sidebar"
      className={`sidebar ${open ? "open" : ""}`}
      aria-label="Primary"
    >
      <div className="sidebar-brand">
        <span className="brand-mark" aria-hidden="true">
          ⬡
        </span>
        <span className="brand-text">CyberSentinel AI</span>
      </div>
      <div className="sidebar-scroll">
        {NAV.map((group) => {
          const items = group.items.filter((i) => !i.minRole || hasRole(user?.role, i.minRole));
          if (items.length === 0) return null;
          return (
            <div className="nav-group" key={group.title}>
              <div className="nav-group-title">{group.title}</div>
              <ul>
                {items.map((item) => (
                  <li key={item.path}>
                    <NavLink
                      to={item.path}
                      end={item.path === "/"}
                      className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
                      onClick={onNavigate}
                    >
                      <span className="nav-icon" aria-hidden="true">
                        {item.icon}
                      </span>
                      <span className="nav-label">{item.label}</span>
                      {item.status !== "live" && (
                        <span className="nav-pill" title="Not yet available">
                          {item.status === "planned" ? "Planned" : "N/A"}
                        </span>
                      )}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
    </nav>
  );
}
