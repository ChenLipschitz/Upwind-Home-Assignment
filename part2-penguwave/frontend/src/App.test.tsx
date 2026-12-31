import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import App from "./App";
import { AuthContext, type AuthState } from "./auth/AuthContext";
import { ADMIN_ONLY_NOTICE } from "./notices";
import type { User } from "./types";

const ok = (body: unknown) =>
  Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json", "X-Total-Count": "0" } }));

function renderAt(path: string, user: User) {
  const auth: AuthState = { user, notice: null, idleWarning: false, login: vi.fn(), logout: vi.fn() };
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
    renderAt("/users", { id: "usr-002", email: "analyst@penguwave.io", role: "analyst", status: "active" });

    expect(await screen.findByRole("heading", { name: "Security Events" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe(ADMIN_ONLY_NOTICE);
    expect(calls.some((path) => path.startsWith("/api/users"))).toBe(false);
  });

  it("lets an admin in", async () => {
    vi.stubGlobal("fetch", () => ok([]));
    renderAt("/users", { id: "usr-001", email: "admin@penguwave.io", role: "admin", status: "active" });
    expect(await screen.findByRole("heading", { name: "User Management" })).toBeTruthy();
  });
});
