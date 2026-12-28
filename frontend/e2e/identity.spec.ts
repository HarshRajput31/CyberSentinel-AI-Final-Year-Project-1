import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("L1 — Active Directory Security & Defense", () => {
  test("analyst sees the identity dashboard with scan controls", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L1 · Active Directory");

    await expect(
      page.getByRole("heading", { name: /Active Directory Security & Defense/ }),
    ).toBeVisible();
    await expect(page.getByText("Posture score")).toBeVisible();
    await expect(page.getByText("Grade F")).toBeVisible();
    await expect(page.getByText("RC4 tickets")).toBeVisible();
    // Highest-risk account surfaced.
    await expect(page.getByText("svc_sql").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan baseline" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan hardened" })).toBeVisible();
  });

  test("findings include a privilege-change detection", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L1 · Active Directory");
    await expect(page.getByText(/added to privileged group 'Domain Admins'/)).toBeVisible();
    await expect(page.getByText(/Reversible password encryption/)).toBeVisible();
  });

  test("viewer cannot run scans (controls hidden)", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "L1 · Active Directory");
    await expect(
      page.getByRole("heading", { name: /Active Directory Security & Defense/ }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan baseline" })).toHaveCount(0);
  });
});
