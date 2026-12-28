import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("L2 — Web Application Security & WAF Defense", () => {
  test("analyst sees the web security dashboard with scan controls", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L2 · Web / WAF");

    await expect(
      page.getByRole("heading", { name: /Web Application Security & WAF Defense/ }),
    ).toBeVisible();
    // Posture + grade from real scan data.
    await expect(page.getByText("Posture score")).toBeVisible();
    await expect(page.getByText("Grade F")).toBeVisible();
    // WAF effectiveness is surfaced (honest, labelled-synthetic metric).
    await expect(page.getByText("Recall", { exact: true })).toBeVisible();
    // Masking validation shows failing cases.
    await expect(page.getByText("mask-email-01")).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan baseline" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan remediated" })).toBeVisible();
  });

  test("findings table renders web security findings", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L2 · Web / WAF");
    await expect(page.getByText(/Secret exposed in response/)).toBeVisible();
    await expect(page.getByText(/Missing security header/)).toBeVisible();
  });

  test("viewer cannot run scans (controls hidden)", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "L2 · Web / WAF");
    await expect(
      page.getByRole("heading", { name: /Web Application Security & WAF Defense/ }),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan baseline" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Scan remediated" })).toHaveCount(0);
  });
});
