import { describe, expect, it } from "vitest";
import { hasRole, ROLE_LEVEL } from "./roles";

describe("role hierarchy", () => {
  it("orders viewer < analyst < admin", () => {
    expect(ROLE_LEVEL.viewer).toBeLessThan(ROLE_LEVEL.analyst);
    expect(ROLE_LEVEL.analyst).toBeLessThan(ROLE_LEVEL.admin);
  });

  it("admin satisfies every minimum", () => {
    expect(hasRole("admin", "viewer")).toBe(true);
    expect(hasRole("admin", "analyst")).toBe(true);
    expect(hasRole("admin", "admin")).toBe(true);
  });

  it("viewer fails analyst/admin requirements", () => {
    expect(hasRole("viewer", "analyst")).toBe(false);
    expect(hasRole("viewer", "admin")).toBe(false);
    expect(hasRole("viewer", "viewer")).toBe(true);
  });

  it("undefined role never satisfies a requirement", () => {
    expect(hasRole(undefined, "viewer")).toBe(false);
  });
});
