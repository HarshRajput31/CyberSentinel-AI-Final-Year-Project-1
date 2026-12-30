import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("AI Commander (A1) + agents", () => {
  test("roster shows all six agents and analyst can run a sweep", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "AI Commander");

    await expect(page.getByRole("heading", { name: /AI Commander \(A1\)/ })).toBeVisible();
    await expect(page.getByText("Agent roster")).toBeVisible();
    for (const id of ["A1", "A2", "A3", "A4", "A5", "A6"]) {
      await expect(page.getByRole("cell", { name: id, exact: true })).toBeVisible();
    }
    await page.getByRole("button", { name: "Run cross-lab sweep" }).click();
    await expect(page.getByText("Cross-lab sweep result")).toBeVisible();
    await expect(page.getByText("Cross-laboratory correlations")).toBeVisible();
    await expect(page.getByText("attack:t1110")).toBeVisible();
  });

  test("viewer sees the roster but cannot run a sweep", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "AI Commander");
    await expect(page.getByRole("heading", { name: /AI Commander \(A1\)/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Run cross-lab sweep" })).toHaveCount(0);
  });
});
