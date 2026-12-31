import type { Role, SecurityEvent, Severity, User, UserStatus } from "./types";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type Listener = () => void;

export interface Page<T> {
  items: T[];
  total: number;
}

// The API's largest page. With more rows than this, the page says how many are not shown.
const PAGE_SIZE = 500;
/** Rows per page of the events table. */
export const EVENTS_PAGE_SIZE = 50;

export interface EventQuery {
  q?: string;
  severity?: Severity;
  limit?: number;
  offset?: number;
}

/**
 * Thin client for the PenguWave API. Requests are same-origin (`/api`, proxied by Vite in dev and by
 * the reverse proxy in production), and authentication rides on the HttpOnly session cookie the
 * browser attaches by itself — no token is ever visible to JavaScript.
 */
class ApiClient {
  private onUnauthorized: Listener | null = null;
  private onForbidden: Listener | null = null;
  // Bumped on every login and logout. A 401 or 403 from a request sent under an earlier session
  // is ignored, so a slow response from the previous user can't sign out the next one.
  private session = 0;
  // When the server last answered a request successfully: proof the session was alive then.
  private lastSuccessAt = 0;
  // The server's idle limit, announced on login and /me (X-Session-Idle-Seconds).
  private idleLimitMs: number | null = null;

  /** How long the session may stay idle before the server ends it, once the server has said. */
  sessionIdleMs() {
    return this.idleLimitMs;
  }

  /** Milliseconds since any request last succeeded (Infinity if none has yet). */
  msSinceLastSuccess() {
    return this.lastSuccessAt ? Date.now() - this.lastSuccessAt : Infinity;
  }

  /** onUnauthorized: a request got 401 (session expired or revoked). onForbidden: 403 (role changed). */
  setListeners(listeners: { onUnauthorized: Listener; onForbidden: Listener } | null) {
    this.onUnauthorized = listeners?.onUnauthorized ?? null;
    this.onForbidden = listeners?.onForbidden ?? null;
  }

  async login(email: string, password: string) {
    const result = await this.request<{ user: User }>("POST", "/api/auth/login", { email, password }, false);
    this.session++;
    return result;
  }

  async logout() {
    try {
      await this.request<{ message: string }>("POST", "/api/auth/logout", undefined, false);
    } catch (err) {
      // 401: there was no session left to end, which is the outcome we wanted.
      if (!(err instanceof ApiError && err.status === 401)) throw err;
    }
    this.session++;
  }

  me() {
    return this.request<User>("GET", "/api/auth/me", undefined, false);
  }


  /**
   * One page of the events this user may see that match the search and severity, and how many
   * match in total. Search, filter and paging all run on the server, over every visible event.
   */
  getEvents(query: EventQuery = {}) {
    const params = new URLSearchParams({ limit: String(query.limit ?? EVENTS_PAGE_SIZE), offset: String(query.offset ?? 0) });
    if (query.q) params.set("q", query.q);
    if (query.severity) params.set("severity", query.severity);
    return this.requestPage<SecurityEvent>(`/api/events?${params}`);
  }

  /** Every matching event (for export), fetched in the API's largest pages. */
  async getAllEvents(query: Omit<EventQuery, "limit" | "offset"> = {}) {
    const all: SecurityEvent[] = [];
    for (;;) {
      const page = await this.getEvents({ ...query, limit: PAGE_SIZE, offset: all.length });
      all.push(...page.items);
      if (!page.items.length || all.length >= page.total) return all;
    }
  }

  /** The user's own change. The server ends their other sessions and keeps this one. */
  changePassword(currentPassword: string, newPassword: string) {
    return this.request<User>(
      "POST",
      "/api/auth/password",
      { current_password: currentPassword, new_password: newPassword }
    );
  }

  /** Admin: a temporary password the user must replace at next login; ends their sessions. */
  resetPassword(id: string, password: string) {
    return this.request<User>("POST", `/api/users/${encodeURIComponent(id)}/password`, { password });
  }

  getUsers() {
    return this.requestPage<User>(`/api/users?limit=${PAGE_SIZE}`);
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

  private async request<T>(method: string, path: string, body?: unknown, notify = true): Promise<T> {
    return (await this.send<T>(method, path, body, notify)).data;
  }

  private async requestPage<T>(path: string): Promise<Page<T>> {
    const { data, response } = await this.send<T[]>("GET", path);
    return { items: data, total: Number(response.headers.get("X-Total-Count") ?? data.length) };
  }

  private async send<T>(method: string, path: string, body?: unknown, notify = true) {
    const session = this.session;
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

    const data = await response.json().catch(() => undefined);
    if (!response.ok) {
      if (notify && session === this.session) {
        if (response.status === 401) this.onUnauthorized?.();
        if (response.status === 403) this.onForbidden?.();
      }
      throw new ApiError(response.status, data?.error ?? fallbackMessage(response.status));
    }
    if (data === undefined) throw new ApiError(response.status, "Unexpected response from the server");
    this.lastSuccessAt = Date.now();
    const idleSeconds = Number(response.headers.get("X-Session-Idle-Seconds"));
    if (idleSeconds > 0) this.idleLimitMs = idleSeconds * 1000;
    return { data: data as T, response };
  }
}

/** For responses without our JSON error body, e.g. the dev proxy's empty 502/500 when the backend is down. */
function fallbackMessage(status: number) {
  return status >= 500 ? "The server is unavailable. Try again in a moment." : `Request failed (${status})`;
}

export const api = new ApiClient();
