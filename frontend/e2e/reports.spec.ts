import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("Reports & Validation", () => {
  test("shows the system validation report with release status and controls", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "Reports");

    await expect(page.getByRole("heading", { name: /Reports & Validation/ })).toBeVisible();
    await expect(page.getByText("Release readiness")).toBeVisible();
    await expect(page.getByText("cleared").first()).toBeVisible();
    await expect(page.getByText("MVP scorecard (measured)")).toBeVisible();
    await expect(page.getByText("Security control validation")).toBeVisible();
    await expect(page.getByText(/Prompt injection resistance/)).toBeVisible();
    // analyst sees export controls
    await expect(page.getByRole("button", { name: "Export Markdown" })).toBeVisible();
  });

  test("viewer sees the report but no generate/export controls", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "Reports");
    await expect(page.getByRole("heading", { name: /Reports & Validation/ })).toBeVisible();
    await expect(page.getByText("Release readiness")).toBeVisible();
    await expect(page.getByRole("button", { name: "Export JSON" })).toHaveCount(0);
  });
});
