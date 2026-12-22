import { cleanup, fireEvent, render, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "../../src/App";
import { I18nProvider, localeStorageKey } from "../../src/i18n";

vi.mock("../../src/pages/SettingsPage", () => {
  throw new Error("fixture missing page chunk");
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.localStorage.clear();
  window.history.replaceState(null, "", "/");
});

test("a failed page chunk leaves navigation and an explicit reload action available", async () => {
  vi.spyOn(window, "scrollTo").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
  window.localStorage.setItem(localeStorageKey, "en");
  window.history.replaceState(null, "", "#settings");
  const view = render(<I18nProvider><App /></I18nProvider>);
  expect(await view.findByRole("button", { name: "Reload page" })).toBeTruthy();
  expect(view.queryByText(/fixture missing page/)).toBeNull();
  fireEvent.click(within(view.getByRole("navigation")).getByRole("button", { name: "New scan" }));
  expect(await view.findByRole("heading", { name: "Security checks" })).toBeTruthy();
  expect(view.queryByRole("button", { name: "Reload page" })).toBeNull();
});
