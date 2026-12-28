import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm } from "./mockApi";

test.describe("authentication", () => {
  test("unauthenticated visit redirects to login", async ({ page }) => {
    await mockApi(page, "analyst");
    await page.goto("/");
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole("heading", { name: "CyberSentinel AI" })).toBeVisible();
  });

  test("valid login lands on the executive overview", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await expect(page.getByRole("heading", { name: "Executive Overview" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Platform health" })).toBeVisible();
  });

  test("sign out returns to the login screen", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/login$/);
  });
});
