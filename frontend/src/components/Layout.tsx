import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { DEMO_MODE } from "../demo/replay";

interface NavItem {
  to: string;
  label: string;
  permission: string;
  icon: string;
  end?: boolean;
}

const NAV: { section: string; items: NavItem[] }[] = [
  {
    section: "Payments",
    items: [
      { to: "/", label: "Overview", permission: "auth:me", icon: "◧", end: true },
      { to: "/payments", label: "Payments", permission: "payments:read", icon: "▤" },
      { to: "/webhooks", label: "Webhooks", permission: "webhooks:read", icon: "⇄" },
    ],
  },
  {
    section: "Security",
    items: [
      { to: "/scans", label: "Scans", permission: "scans:read", icon: "◎" },
      { to: "/findings", label: "Findings", permission: "findings:read", icon: "⚑" },
      { to: "/compare", label: "Scan comparison", permission: "scans:read", icon: "⇋" },
    ],
  },
  {
    section: "Administration",
    items: [
      { to: "/audit-logs", label: "Audit log", permission: "audit:read", icon: "⛓" },
      { to: "/users", label: "Users", permission: "users:read", icon: "◉" },
    ],
  },
];

const TITLES: Record<string, string> = {
  "/": "Overview",
  "/payments": "Payments",
  "/webhooks": "Webhooks",
  "/scans": "Scans",
  "/findings": "Findings",
  "/compare": "Scan comparison",
  "/audit-logs": "Audit log",
  "/users": "Users",
};

export function Layout() {
  const { user, can, logout } = useAuth();
  const location = useLocation();
  const title =
    TITLES[location.pathname] ??
    (location.pathname.startsWith("/payments/")
      ? "Payment detail"
      : location.pathname.startsWith("/findings/")
        ? "Finding detail"
        : "TransactGuard");

  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main navigation">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            TG
          </span>
          <div>
            <div className="brand-name">TransactGuard</div>
            <div className="brand-sub">Payments &amp; API security</div>
          </div>
        </div>
        {NAV.map((group) => {
          const items = group.items.filter((item) => can(item.permission));
          if (items.length === 0) return null;
          return (
            <div key={group.section}>
              <div className="nav-section">{group.section}</div>
              {items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
                >
                  <span className="nav-icon" aria-hidden="true">
                    {item.icon}
                  </span>
                  {item.label}
                </NavLink>
              ))}
            </div>
          );
        })}
        <div className="sidebar-footer">
          <div className="who">{user?.email}</div>
          <div className="role">{user?.role.replace(/_/g, " ")}</div>
          <button type="button" className="btn btn-sm mt-8" onClick={() => void logout()}>
            Sign out
          </button>
        </div>
      </nav>
      <div className="main">
        {DEMO_MODE ? (
          <div className="demo-banner" role="status">
            <strong>Recorded demo</strong>
            <span>
              Captured from a real scan of the flawed lab. Read-only; nothing here talks to a server.
            </span>
          </div>
        ) : null}
        <header className="topbar">
          <div>
            <div className="crumbs">TransactGuard / {title}</div>
          </div>
          <div className="row">
            <span className="badge badge-neutral">{user?.role.replace(/_/g, " ")}</span>
          </div>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
