import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import AuthProvider from "./AuthProvider";
import { api } from "../api";
import { IDLE_SIGNED_OUT_NOTICE, SESSION_ENDED_NOTICE } from "../notices";
import { useAuth } from "./AuthContext";

const admin = { id: "usr-001", email: "admin@penguwave.io", role: "admin", status: "active" };
const analyst = { id: "usr-002", email: "analyst@penguwave.io", role: "analyst", status: "active" };

function Probe() {
  const { user, notice, idleWarning, login, logout } = useAuth();
  if (user === undefined) return <p>loading</p>;
  return (
    <>
      <p>{user ? `signed in as ${user.email}` : "signed out"}</p>
      {notice && <p role="alert">{notice}</p>}
      {idleWarning && <p>idle warning</p>}
      <button onClick={logout}>logout</button>
      <button onClick={() => login("analyst@penguwave.io", "pw")}>login</button>
    </>
  );
}

const json = (status: number, body: unknown) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

/** Routes fetch calls by path; `logout` decides how POST /api/auth/logout behaves. */
function stubServer(logout: () => Promise<Response>) {
  vi.stubGlobal("fetch", (path: string) => (path === "/api/auth/me" ? json(200, admin) : logout()));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("AuthProvider logout", () => {
  it("stays signed in and says so when the server could not end the session", async () => {
    stubServer(() => Promise.reject(new TypeError("network down")));
    render(<AuthProvider><Probe /></AuthProvider>);
    fireEvent.click(await screen.findByText("logout"));

    expect(await screen.findByRole("alert")).toHaveProperty("textContent", expect.stringContaining("still signed in"));
    expect(screen.getByText("signed in as admin@penguwave.io")).toBeTruthy();
  });

  it("signs out once the server confirms (or there was no session left)", async () => {
    for (const reply of [() => json(200, { message: "Logged out" }), () => json(401, { error: "Authentication required" })]) {
      stubServer(reply);
      render(<AuthProvider><Probe /></AuthProvider>);
      fireEvent.click(await screen.findByText("logout"));
      expect(await screen.findByText("signed out")).toBeTruthy();
      cleanup();
    }
  });

  it("reports a server failure on load instead of pretending the user is signed out", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response("", { status: 502 })));
    render(<AuthProvider><Probe /></AuthProvider>);
    expect(await screen.findByRole("alert")).toHaveProperty("textContent", "The server is unavailable. Try again in a moment.");
  });
});

describe("AuthProvider reacts to the server ending the session", () => {
  it("shows the login state when any request comes back 401", async () => {
    vi.stubGlobal("fetch", (path: string) =>
      path === "/api/auth/me" ? json(200, admin) : json(401, { error: "Authentication required" })
    );
    render(<AuthProvider><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");
    await api.getEvents().catch(() => undefined); // e.g. the admin disabled us meanwhile
    expect(await screen.findByText("signed out")).toBeTruthy();
  });

  it("ignores a late 401 from the previous session after someone signs in again", async () => {
    let releaseOld!: () => void;
    const oldRequest = new Promise<Response>((resolve) => {
      releaseOld = () => void json(401, { error: "Authentication required" }).then(resolve);
    });
    vi.stubGlobal("fetch", (path: string) => {
      if (path === "/api/auth/me") return json(200, admin);
      if (path === "/api/auth/logout") return json(200, { message: "Logged out" });
      if (path === "/api/auth/login") return json(200, { user: analyst });
      return oldRequest; // a slow request the first user sent before logging out
    });
    render(<AuthProvider><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");
    const stale = api.getEvents().catch(() => undefined);

    fireEvent.click(screen.getByText("logout"));
    await screen.findByText("signed out");
    fireEvent.click(screen.getByText("login"));
    await screen.findByText("signed in as analyst@penguwave.io");

    releaseOld(); // the admin's old request finally answers 401...
    await stale;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.getByText("signed in as analyst@penguwave.io")).toBeTruthy(); // ...and changes nothing
  });
});

describe("AuthProvider explains and detects an ended session", () => {
  it("says the session ended when a request gets 401 mid-session", async () => {
    vi.stubGlobal("fetch", (path: string) =>
      path === "/api/auth/me" ? json(200, admin) : json(401, { error: "Authentication required" })
    );
    render(<AuthProvider><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");
    await api.getEvents().catch(() => undefined);
    expect((await screen.findByRole("alert")).textContent).toBe(SESSION_ENDED_NOTICE);
  });

  it("says nothing when the app simply opens without a session", async () => {
    vi.stubGlobal("fetch", () => json(401, { error: "Authentication required" }));
    render(<AuthProvider><Probe /></AuthProvider>);
    await screen.findByText("signed out");
    expect(screen.queryByRole("alert")).toBeNull();
  });

});

describe("AuthProvider idle sign-out (no background polling)", () => {
  // Fast clocks for tests; the server announces a 1-second idle limit.
  const fast = { tickMs: 20, keepAliveMs: 10_000, recheckMs: 10_000 };
  const withIdle = (status: number, body: unknown) =>
    Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json", "X-Session-Idle-Seconds": "1" },
      })
    );
  const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
  const activity = () => act(() => void window.dispatchEvent(new Event("pointerdown")));

  it("warns, then signs out at the server's idle limit, sending only the logout", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", (path: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${path}`);
      return path === "/api/auth/me" ? withIdle(200, admin) : json(200, { message: "Logged out" });
    });
    render(<AuthProvider timing={fast}><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");

    expect(await screen.findByText("idle warning")).toBeTruthy(); // a minute before (here: 250 ms)
    expect(await screen.findByText("signed out")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(IDLE_SIGNED_OUT_NOTICE);
    expect(calls).toEqual(["GET /api/auth/me", "POST /api/auth/logout"]); // nothing while idle
  });

  it("stays signed in while the user is active, and the warning goes away", async () => {
    vi.stubGlobal("fetch", () => withIdle(200, admin));
    render(<AuthProvider timing={fast}><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");
    for (let i = 0; i < 8; i++) {
      await sleep(200); // 1.6 s in all: longer than the 1 s limit
      activity();
    }
    expect(screen.getByText("signed in as admin@penguwave.io")).toBeTruthy();
    expect(screen.queryByText("idle warning")).toBeNull();
  });

  it("tells the server about real activity, but at most once per keep-alive interval", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", (path: string) => {
      calls.push(path);
      return withIdle(200, admin);
    });
    render(<AuthProvider timing={{ ...fast, keepAliveMs: 300 }}><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");
    for (let i = 0; i < 20; i++) {
      activity();
      await sleep(50); // 20 activity events over 1 s
    }
    const keepAlives = calls.filter((path) => path === "/api/auth/me").length - 1;
    expect(keepAlives).toBeGreaterThanOrEqual(2);
    expect(keepAlives).toBeLessThanOrEqual(4); // throttled, not one request per event
  });

  it("re-checks once when the tab becomes visible, and notices a session ended meanwhile", async () => {
    let alive = true;
    vi.stubGlobal("fetch", () => (alive ? withIdle(200, admin) : json(401, { error: "Authentication required" })));
    render(<AuthProvider timing={{ ...fast, recheckMs: 0 }}><Probe /></AuthProvider>);
    await screen.findByText("signed in as admin@penguwave.io");

    alive = false; // e.g. an admin disabled us while we were in another tab
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    // Generous timeout: under a loaded parallel run the default 1 s was occasionally too short.
    expect(await screen.findByText("signed out", {}, { timeout: 5000 })).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(SESSION_ENDED_NOTICE);
  });
});
