import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "../api";
import { IDLE_SIGNED_OUT_NOTICE, SESSION_ENDED_NOTICE } from "../notices";
import type { User } from "../types";
import { AuthContext } from "./AuthContext";
import { DEFAULT_IDLE_TIMING, useIdleSignOut, type IdleTiming } from "./useIdleSignOut";

const isUnauthorized = (err: unknown) => err instanceof ApiError && err.status === 401;

/**
 * Knows who is signed in. The session lives in an HttpOnly cookie JavaScript can't read, so the
 * server is asked on load and after a 403 (our role may have changed). While signed in, an idle
 * timer (no polling, see useIdleSignOut) signs the user out at the server's idle limit, so an
 * unattended screen doesn't keep showing events.
 */
export default function AuthProvider({ children, timing = DEFAULT_IDLE_TIMING }: { children: ReactNode; timing?: IdleTiming }) {
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const [notice, setNotice] = useState<string | null>(null);
  const signedIn = useRef(false);

  useEffect(() => {
    signedIn.current = Boolean(user);
  }, [user]);

  /** The server ended our session: show the login form, and say why if we were signed in. */
  const sessionEnded = useCallback(() => {
    if (signedIn.current) setNotice(SESSION_ENDED_NOTICE);
    setUser(null);
  }, []);

  /** Who are we? Used on load and after a 403. */
  const refresh = useCallback(() => {
    api.me().then(
      (me) => {
        setUser(me);
        setNotice(null);
      },
      (err) => {
        if (isUnauthorized(err)) return sessionEnded();
        setUser(null);
        setNotice(err.message); // e.g. the server is down: worth saying
      }
    );
  }, [sessionEnded]);

  useEffect(() => {
    refresh();
    api.setListeners({ onUnauthorized: sessionEnded, onForbidden: refresh });
    return () => api.setListeners(null);
  }, [refresh, sessionEnded]);

  /** Idle limit reached: end the session on the server too, and clear the screen either way. */
  const signOutIdle = useCallback(() => {
    void api.logout().catch(() => undefined); // if this fails, the server's own idle limit ends it
    setNotice(IDLE_SIGNED_OUT_NOTICE);
    setUser(null);
  }, []);

  const { warning: idleWarning } = useIdleSignOut({
    active: Boolean(user),
    idleMs: user ? api.sessionIdleMs() : null,
    timing,
    onIdle: signOutIdle,
    onSessionEnded: sessionEnded,
  });

  const login = useCallback(async (email: string, password: string) => {
    const { user } = await api.login(email, password);
    setNotice(null);
    setUser(user);
  }, []);

  const logout = useCallback(async () => {
    // Only show "signed out" once the server has really ended the session; otherwise a reload
    // would sign the user straight back in (bad on a shared workstation).
    try {
      await api.logout();
      setNotice(null);
      setUser(null);
    } catch (err) {
      setNotice(`Logout failed: ${err instanceof ApiError ? err.message : "unknown error"}. You are still signed in.`);
    }
  }, []);

  const changePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    setUser(await api.changePassword(currentPassword, newPassword));
  }, []);

  const value = useMemo(
    () => ({ user, notice, idleWarning, login, logout, changePassword }),
    [user, notice, idleWarning, login, logout, changePassword]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
