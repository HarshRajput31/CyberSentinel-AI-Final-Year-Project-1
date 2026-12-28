import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick, openNav } from "./mockApi";

test.describe("access control (RBAC)", () => {
  test("viewer does not see admin navigation", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await expect(page.getByRole("heading", { name: "Executive Overview" })).toBeVisible();
    await openNav(page);
    await expect(page.getByRole("link", { name: "User Management" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Audit Log" })).toHaveCount(0);
    // Non-admin item is still visible to everyone.
    await expect(page.getByRole("link", { name: "System Resources" })).toBeVisible();
  });

  test("viewer is redirected from an admin-only route", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await page.goto("/admin/users");
    await expect(page).toHaveURL(/\/forbidden$/);
    await expect(page.getByText("You don't have access to this page")).toBeVisible();
  });

  test("admin can reach user management and audit log", async ({ page }) => {
    await mockApi(page, "admin");
    await loginViaForm(page);
    await navClick(page, "User Management");
    await expect(page.getByRole("heading", { name: "User Management" })).toBeVisible();

    await navClick(page, "Audit Log");
    await expect(page.getByRole("heading", { name: "Audit Log" })).toBeVisible();
    await expect(page.getByText("auth.login")).toBeVisible();
  });
});
