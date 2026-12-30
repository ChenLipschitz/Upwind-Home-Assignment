import type { Role, SecurityEvent, User, UserStatus } from "./types";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type UnauthorizedListener = () => void;

/**
 * Thin client for the PenguWave API. Requests are same-origin (`/api`, proxied by Vite in dev and by
 * the reverse proxy in production), and authentication rides on the HttpOnly session cookie the
 * browser attaches by itself — no token is ever visible to JavaScript.
 */
class ApiClient {
  private onUnauthorized: UnauthorizedListener | null = null;

  /** Called when an authenticated request gets 401 (session expired or revoked). */
  setUnauthorizedListener(listener: UnauthorizedListener | null) {
    this.onUnauthorized = listener;
  }

  login(email: string, password: string) {
    return this.request<{ user: User }>("POST", "/api/auth/login", { email, password }, false);
  }

  logout() {
    return this.request<{ message: string }>("POST", "/api/auth/logout", undefined, false);
  }

  me() {
    return this.request<User>("GET", "/api/auth/me", undefined, false);
  }

  getEvents() {
    return this.request<SecurityEvent[]>("GET", "/api/events");
  }

  getUsers() {
    return this.request<User[]>("GET", "/api/users");
  }

  createUser(user: { email: string; password: string; role: Role }) {
    return this.request<User>("POST", "/api/users", user);
  }

  updateUser(id: string, changes: { role?: Role; status?: UserStatus }) {
    return this.request<User>("PATCH", `/api/users/${encodeURIComponent(id)}`, changes);
  }

  deleteUser(id: string) {
    return this.request<{ message: string }>("DELETE", `/api/users/${encodeURIComponent(id)}`);
  }

  private async request<T>(method: string, path: string, body?: unknown, notifyOn401 = true): Promise<T> {
    let response: Response;
    try {
      response = await fetch(path, {
        method,
        credentials: "same-origin",
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      throw new ApiError(0, "Cannot reach the server. Is the backend running?");
    }

    const data = await response.json().catch(() => null);
    if (!response.ok) {
      if (response.status === 401 && notifyOn401) this.onUnauthorized?.();
      throw new ApiError(response.status, data?.error ?? `Request failed (${response.status})`);
    }
    return data as T;
  }
}

export const api = new ApiClient();
