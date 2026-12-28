import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("navigation", () => {
  test("can navigate between primary sections", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);

    await navClick(page, "SOC Dashboard");
    await expect(page.getByRole("heading", { name: "Central SOC Dashboard" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "At a glance" })).toBeVisible();

    await navClick(page, "Event Explorer");
    await expect(page.getByRole("heading", { name: "Event Explorer" })).toBeVisible();

    await navClick(page, /L5 · Malware Sandbox/);
    await expect(page.getByRole("heading", { name: /Isolated Malware Analysis Sandbox/ })).toBeVisible();
    await expect(page.getByText("Planned — not yet available")).toBeVisible();

    await navClick(page, "Settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  });

  test("unknown route shows the 404 page", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await page.goto("/does-not-exist");
    await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  });
});
