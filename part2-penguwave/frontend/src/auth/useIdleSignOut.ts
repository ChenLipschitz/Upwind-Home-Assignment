import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";

// User actions that count as "still here". They are watched locally: no network request.
const ACTIVITY_EVENTS = ["pointerdown", "keydown", "wheel", "scroll", "touchstart"] as const;

export interface IdleTiming {
  /** How often the local timer looks at the clock (no network). */
  tickMs: number;
  /** While the user is active, tell the server at most this often (so its idle clock agrees). */
  keepAliveMs: number;
  /** When the tab becomes visible again, ask the server at most this often. */
  recheckMs: number;
}

export const DEFAULT_IDLE_TIMING: IdleTiming = {
  tickMs: 1_000,
  keepAliveMs: 5 * 60_000,
  // The end-to-end build shortens this (VITE_SESSION_RECHECK_MS) to test the real thing.
  recheckMs: Number(import.meta.env.VITE_SESSION_RECHECK_MS ?? 60_000),
};

/**
 * Signs the user out after the server's idle limit without any background polling.
 *
 * - Activity (clicks, keys, scrolling) is tracked in the browser. A minute before the limit a
 *   warning is shown; at the limit `onIdle` runs (sign out and clear the screen).
 * - So the server's idle clock agrees with the user's real activity, an active user who hasn't
 *   made a request for `keepAliveMs` sends one /me. Nothing is sent while the user is idle.
 * - When the tab becomes visible again, one /me check (at most every `recheckMs`) catches a
 *   session the server ended meanwhile (disabled user, 8-hour limit).
 */
export function useIdleSignOut(options: {
  active: boolean;
  idleMs: number | null;
  timing: IdleTiming;
  onIdle: () => void;
  onSessionEnded: () => void;
}): { warning: boolean } {
  const { active, idleMs, timing, onIdle, onSessionEnded } = options;
  const [warning, setWarning] = useState(false);
  // Latest callbacks without restarting the timer when the parent re-renders.
  const callbacks = useRef({ onIdle, onSessionEnded });
  useEffect(() => {
    callbacks.current = { onIdle, onSessionEnded };
  });

  useEffect(() => {
    if (!active || !idleMs) return;
    let lastActivity = Date.now();
    let warned = false;
    let finished = false;
    const warnAt = idleMs - Math.min(60_000, idleMs / 4);

    const askServer = () =>
      api.me().catch((err) => {
        if (err instanceof ApiError && err.status === 401 && !finished) {
          finished = true;
          callbacks.current.onSessionEnded();
        }
      });

    const tick = () => {
      if (finished) return;
      const idle = Date.now() - lastActivity;
      if (idle >= idleMs) {
        finished = true;
        setWarning(false);
        callbacks.current.onIdle();
      } else if (idle >= warnAt && !warned) {
        warned = true;
        setWarning(true);
      }
    };

    const onActivity = () => {
      if (finished) return;
      lastActivity = Date.now();
      if (warned) {
        warned = false;
        setWarning(false);
      }
      if (api.msSinceLastSuccess() >= timing.keepAliveMs) void askServer();
    };

    const onVisible = () => {
      if (document.visibilityState !== "visible") return;
      tick(); // may already be past the idle limit
      if (!finished && api.msSinceLastSuccess() >= timing.recheckMs) void askServer();
    };

    for (const name of ACTIVITY_EVENTS) window.addEventListener(name, onActivity, { passive: true });
    document.addEventListener("visibilitychange", onVisible);
    const timer = window.setInterval(tick, timing.tickMs);
    return () => {
      finished = true;
      setWarning(false);
      for (const name of ACTIVITY_EVENTS) window.removeEventListener(name, onActivity);
      document.removeEventListener("visibilitychange", onVisible);
      window.clearInterval(timer);
    };
  }, [active, idleMs, timing]);

  return { warning };
}
