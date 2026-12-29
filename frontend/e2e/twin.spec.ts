import { test, expect } from "@playwright/test";
import { mockApi, loginViaForm, navClick } from "./mockApi";

test.describe("Enterprise Digital Twin", () => {
  test("digital twin page shows the synthetic enterprise and scenarios", async ({ page }) => {
    await mockApi(page, "admin");
    await loginViaForm(page);
    await navClick(page, "Digital Twin");

    await expect(page.getByRole("heading", { name: /Enterprise Digital Twin/ })).toBeVisible();
    await expect(page.getByText("cybersentinel.test").first()).toBeVisible();
    await expect(page.getByText("Prerecorded incident scenarios")).toBeVisible();
    await expect(page.getByText(/Finance BEC/).first()).toBeVisible();
    // admin sees replay controls
    await expect(page.getByRole("button", { name: "Replay" }).first()).toBeVisible();
  });

  test("asset inventory lists the synthetic enterprise", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "Asset Inventory");

    await expect(page.getByRole("heading", { name: "Asset Inventory" })).toBeVisible();
    await expect(page.getByText("Crown jewels")).toBeVisible();
    await expect(page.getByText("DC01")).toBeVisible();
    await expect(page.getByText("dana.lee@cybersentinel.test")).toBeVisible();
  });

  test("viewer does not see twin admin controls", async ({ page }) => {
    await mockApi(page, "viewer");
    await loginViaForm(page);
    await navClick(page, "Digital Twin");
    await expect(page.getByRole("heading", { name: /Enterprise Digital Twin/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Replay" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Seed twin" })).toHaveCount(0);
  });
});
