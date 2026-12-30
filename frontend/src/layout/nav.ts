import type { Role } from "../api/client";

export type NavStatus = "live" | "planned" | "unavailable";

export interface NavItem {
  path: string;
  label: string;
  icon: string;
  minRole?: Role;
  status: NavStatus;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

// `status` reflects whether a real backend exists yet (Phase 02). Items marked
// "planned"/"unavailable" render honest placeholder pages — never fabricated data.
export const NAV: NavGroup[] = [
  {
    title: "Overview",
    items: [
      { path: "/", label: "Executive Overview", icon: "📊", status: "live" },
      { path: "/soc", label: "SOC Dashboard", icon: "🛡️", status: "live" },
      { path: "/posture", label: "Security Posture", icon: "🎯", status: "live" },
    ],
  },
  {
    title: "Operations",
    items: [
      { path: "/events", label: "Event Explorer", icon: "🔎", status: "live" },
      { path: "/alerts", label: "Alerts", icon: "🔔", status: "live" },
      { path: "/incidents", label: "Incidents", icon: "🚨", status: "live" },
      { path: "/rules", label: "Detection Rules", icon: "📐", status: "live" },
      { path: "/assets", label: "Asset Inventory", icon: "🖥️", status: "live" },
      { path: "/twin", label: "Digital Twin", icon: "🏢", status: "live" },
      { path: "/reports", label: "Reports", icon: "📄", status: "planned" },
    ],
  },
  {
    title: "AI",
    items: [
      { path: "/commander", label: "AI Commander", icon: "🤖", status: "live" },
      { path: "/soc-agent", label: "SOC Agent (A4)", icon: "🧠", status: "live" },
    ],
  },
  {
    title: "Laboratories",
    items: [
      { path: "/labs/l1", label: "L1 · Active Directory", icon: "🔐", status: "live" },
      { path: "/labs/l2", label: "L2 · Web / WAF", icon: "🌐", status: "live" },
      { path: "/labs/l3", label: "L3 · SIEM / SOC", icon: "📥", status: "planned" },
      { path: "/labs/l4", label: "L4 · Phishing", icon: "🎣", status: "live" },
      { path: "/labs/l5", label: "L5 · Malware Sandbox", icon: "🧪", status: "live" },
    ],
  },
  {
    title: "Administration",
    items: [
      { path: "/admin/users", label: "User Management", icon: "👥", minRole: "admin", status: "live" },
      { path: "/admin/audit", label: "Audit Log", icon: "📜", minRole: "admin", status: "live" },
      { path: "/admin/resources", label: "System Resources", icon: "📈", status: "live" },
      { path: "/settings", label: "Settings", icon: "⚙️", status: "live" },
    ],
  },
];
