import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("A4 SOC Agent + SVC-LLM", () => {
  test("analyst sees the gateway status and triage findings", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "SOC Agent (A4)");

    await expect(page.getByRole("heading", { name: /SOC Agent \(A4\)/ })).toBeVisible();
    await expect(page.getByText("SVC-LLM gateway")).toBeVisible();
    await expect(page.getByText("offline", { exact: false }).first()).toBeVisible();
    await expect(page.getByText("claude-sonnet-5-6").first()).toBeVisible();
    await expect(page.getByText(/nginx_sqli/).first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Triage new alerts" })).toBeVisible();
  });

  test("findings show deterministic verdict + explainable rationale", async ({ page }) => {
    await mockApi(page, "analyst");
    await loginViaForm(page);
    await navClick(page, "SOC Agent (A4)");
    await expect(page.getByText(/Deterministic triage/).first()).toBeVisible();
    await expect(page.getByText(/Escalate to incident response/).first()).toBeVisible();
  });

  test("viewer cannot trigger triage (control hidden)", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "SOC Agent (A4)");
    await expect(page.getByRole("heading", { name: /SOC Agent \(A4\)/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Triage new alerts" })).toHaveCount(0);
  });
});
