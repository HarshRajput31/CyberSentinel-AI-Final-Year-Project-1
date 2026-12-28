import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./ProtectedRoute";
import type { Me } from "../api/client";

// Control what useAuth returns per test.
const mockAuth = vi.fn();
vi.mock("./AuthProvider", () => ({
  useAuth: () => mockAuth(),
}));

function renderAt(initial: string, element: React.ReactNode) {
  return render(
    <MemoryRouter initialEntries={[initial]}>
      <Routes>
        <Route path="/login" element={<div>login page</div>} />
        <Route path="/forbidden" element={<div>forbidden page</div>} />
        <Route path="/secret" element={element} />
      </Routes>
    </MemoryRouter>,
  );
}

const admin: Me = { id: "1", username: "a", email: null, role: "admin", is_active: true, permissions: [] };
const viewer: Me = { id: "2", username: "v", email: null, role: "viewer", is_active: true, permissions: [] };

describe("ProtectedRoute", () => {
  it("redirects anonymous users to /login", () => {
    mockAuth.mockReturnValue({ user: null, loading: false });
    renderAt("/secret", <ProtectedRoute><div>secret</div></ProtectedRoute>);
    expect(screen.getByText("login page")).toBeInTheDocument();
  });

  it("shows a loading state while resolving", () => {
    mockAuth.mockReturnValue({ user: null, loading: true });
    renderAt("/secret", <ProtectedRoute><div>secret</div></ProtectedRoute>);
    expect(screen.getByRole("status")).toBeInTheDocument();
  });

  it("allows an authenticated user through", () => {
    mockAuth.mockReturnValue({ user: viewer, loading: false });
    renderAt("/secret", <ProtectedRoute><div>secret</div></ProtectedRoute>);
    expect(screen.getByText("secret")).toBeInTheDocument();
  });

  it("blocks a viewer from an admin-only route", () => {
    mockAuth.mockReturnValue({ user: viewer, loading: false });
    renderAt("/secret", <ProtectedRoute minRole="admin"><div>secret</div></ProtectedRoute>);
    expect(screen.getByText("forbidden page")).toBeInTheDocument();
  });

  it("admits an admin to an admin-only route", () => {
    mockAuth.mockReturnValue({ user: admin, loading: false });
    renderAt("/secret", <ProtectedRoute minRole="admin"><div>secret</div></ProtectedRoute>);
    expect(screen.getByText("secret")).toBeInTheDocument();
  });
});
