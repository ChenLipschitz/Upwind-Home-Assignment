import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import App from "./App";
import { AuthContext, type AuthState } from "./auth/AuthContext";
import { ADMIN_ONLY_NOTICE } from "./notices";
import type { User } from "./types";

const ok = (body: unknown) =>
  Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json", "X-Total-Count": "0" } }));

function renderAt(path: string, user: User, changePassword: AuthState["changePassword"] = vi.fn()) {
  const auth: AuthState = { user, notice: null, idleWarning: false, login: vi.fn(), logout: vi.fn(), changePassword };
  return render(
    <AuthContext.Provider value={auth}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </AuthContext.Provider>
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("the Users page guard", () => {
  it("sends a non-admin to the events page with a note, without calling the users API", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", (path: string) => {
      calls.push(path);
      return ok([]);
    });
    renderAt("/users", { id: "usr-002", email: "analyst@penguwave.io", role: "analyst", status: "active", must_change_password: false });

    expect(await screen.findByRole("heading", { name: "Security Events" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe(ADMIN_ONLY_NOTICE);
    expect(calls.some((path) => path.startsWith("/api/users"))).toBe(false);
  });

  it("lets an admin in", async () => {
    vi.stubGlobal("fetch", () => ok([]));
    renderAt("/users", { id: "usr-001", email: "admin@penguwave.io", role: "admin", status: "active", must_change_password: false });
    expect(await screen.findByRole("heading", { name: "User Management" })).toBeTruthy();
  });
});

describe("an admin-chosen password", () => {
  const pending: User = { id: "usr-009", email: "new@penguwave.io", role: "admin", status: "active", must_change_password: true };

  it("shows only the change form: no page, no navigation, no API calls for data", () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", (path: string) => {
      calls.push(path);
      return ok([]);
    });
    renderAt("/users", pending);
    expect(screen.getByRole("heading", { name: "Change password" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toMatch(/set by an administrator/);
    expect(screen.queryByRole("heading", { name: "User Management" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Events" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Users" })).toBeNull();
    expect(screen.getByRole("button", { name: "Logout" })).toBeTruthy();
    expect(calls).toEqual([]);
  });

  it("checks that the new passwords match before calling the server", async () => {
    const changePassword = vi.fn().mockResolvedValue(undefined);
    renderAt("/events", pending, changePassword);
    const fill = (label: RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
    fill(/Current password/, "chosen-by-admin");
    fill(/^New password/, "my-own-new-password");
    fill(/Repeat/, "my-own-new-passwordX");
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The new passwords don't match");
    expect(changePassword).not.toHaveBeenCalled();

    fill(/Repeat/, "my-own-new-password");
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/Password changed/)).toBeTruthy();
    expect(changePassword).toHaveBeenCalledWith("chosen-by-admin", "my-own-new-password");
  });
});
