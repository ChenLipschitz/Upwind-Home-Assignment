import { useState } from "react";
import { ApiError } from "../api";
import { useAuth } from "../auth/AuthContext";

const PASSWORD_MIN = 12;

/**
 * The user's own password change. `forced`: an admin chose the current password (new account or
 * reset), and the server refuses everything else until it is replaced, so this is all we show.
 */
export default function ChangePasswordPage({ forced = false }: { forced?: boolean }) {
  const { changePassword } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setDone(false);
    if (next !== confirm) {
      setError("The new passwords don't match");
      return;
    }
    setSubmitting(true);
    try {
      await changePassword(current, next);
      setDone(true);
      setCurrent("");
      setNext("");
      setConfirm("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not change the password");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="page-container" style={{ maxWidth: 420 }}>
      <h1>Change password</h1>
      {forced && (
        <p className="form-notice" role="status">
          Your password was set by an administrator. Choose your own to continue.
        </p>
      )}
      {done && (
        <p className="form-notice" role="status">
          Password changed. Your other sessions were signed out.
        </p>
      )}
      <form onSubmit={handleSubmit}>
        <div style={{ marginBottom: 12 }}>
          <label htmlFor="current-password">Current password</label>
          <input
            id="current-password"
            type="password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
            autoComplete="current-password"
            required
          />
        </div>
        <div style={{ marginBottom: 12 }}>
          <label htmlFor="new-password-self">New password (at least {PASSWORD_MIN} characters)</label>
          <input
            id="new-password-self"
            type="password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
            autoComplete="new-password"
            minLength={PASSWORD_MIN}
            maxLength={128}
            required
          />
        </div>
        <div style={{ marginBottom: 16 }}>
          <label htmlFor="confirm-password">Repeat the new password</label>
          <input
            id="confirm-password"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
            required
          />
        </div>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn-primary" disabled={submitting}>
          {submitting ? "Saving…" : "Change password"}
        </button>
      </form>
    </div>
  );
}
