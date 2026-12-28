import { describe, expect, it, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ThemeProvider } from "../theme/ThemeProvider";
import { ThemeToggle } from "./ThemeToggle";

describe("ThemeToggle", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
  });

  it("toggles the document theme and persists it", async () => {
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );
    const initial = document.documentElement.getAttribute("data-theme");
    await userEvent.click(screen.getByRole("button"));
    const after = document.documentElement.getAttribute("data-theme");
    expect(after).not.toEqual(initial);
    expect(localStorage.getItem("cs_theme")).toEqual(after);
  });
});
