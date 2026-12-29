import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("L4 — AI Phishing Detection", () => {
  test("analyst sees the phishing dashboard with model comparison", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L4 · Phishing");

    await expect(page.getByRole("heading", { name: /AI Phishing Detection/ })).toBeVisible();
    await expect(page.getByText("Posture score")).toBeVisible();
    await expect(page.getByText("Grade A")).toBeVisible();
    await expect(page.getByText("Model comparison (held-out split)")).toBeVisible();
    // both baselines appear in the leaderboard
    await expect(page.getByText("logistic_regression").first()).toBeVisible();
    await expect(page.getByText("random_forest").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan baseline" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan tuned" })).toBeVisible();
  });

  test("flagged messages show explainable indicators", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "L4 · Phishing");
    await expect(page.getByText(/your CorpBank account will be suspended/)).toBeVisible();
    await expect(page.getByText("hdr_dmarc_fail").first()).toBeVisible();
  });

  test("viewer cannot run scans (controls hidden)", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "L4 · Phishing");
    await expect(page.getByRole("heading", { name: /AI Phishing Detection/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan tuned" })).toHaveCount(0);
  });
});
