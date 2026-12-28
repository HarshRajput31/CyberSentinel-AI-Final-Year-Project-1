import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "./AuthProvider";
import { hasRole } from "../lib/roles";
import type { Role } from "../api/client";
import { Spinner } from "../components/Spinner";

export function ProtectedRoute({
  children,
  minRole,
}: {
  children: ReactNode;
  minRole?: Role;
}) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="centered">
        <Spinner label="Loading…" />
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  if (minRole && !hasRole(user.role, minRole)) {
    return <Navigate to="/forbidden" replace />;
  }
  return <>{children}</>;
}
