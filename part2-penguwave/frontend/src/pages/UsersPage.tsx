import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import { useAuth } from "../auth/AuthContext";
import { ROLES, type Role, type User } from "../types";

const PASSWORD_MIN = 12;

const errorMessage = (err: unknown) => (err instanceof ApiError ? err.message : "Something went wrong");

export default function UsersPage() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState<User[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false); // one change at a time: no double-submits
  const latestLoad = useRef(0);

  const [showForm, setShowForm] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<Role>("analyst");

  // Password reset: a temporary password the user must replace at their next login.
  const [resetFor, setResetFor] = useState<User | null>(null);
  const [resetPassword, setResetPassword] = useState("");
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(() => {
    const thisLoad = ++latestLoad.current;
    api.getUsers().then(
      (page) => {
        if (thisLoad !== latestLoad.current) return; // a newer list is on its way
        setUsers(page.items);
        setTotal(page.total);
      },
      (err) => setError(errorMessage(err))
    );
  }, []);

  useEffect(load, [load]);

  /** Runs a change against the API, then reloads the list (the server is the source of truth). */
  const run = async (action: () => Promise<unknown>) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await action();
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    } finally {
      setBusy(false);
      load();
    }
  };

  const handleAddUser = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await run(() => api.createUser({ email: newEmail, password: newPassword, role: newRole }));
    if (ok) {
      setNewEmail("");
      setNewPassword("");
      setNewRole("analyst");
      setShowForm(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetFor) return;
    const target = resetFor;
    const ok = await run(() => api.resetPassword(target.id, resetPassword));
    if (ok) {
      setResetFor(null);
      setResetPassword("");
      setNotice(`Password reset for ${target.email}. They were signed out and must choose a new password at their next login.`);
    }
  };

  const handleDelete = (user: User) => {
    if (window.confirm(`Delete ${user.email}? This cannot be undone.`)) {
      void run(() => api.deleteUser(user.id));
    }
  };

  return (
    <div className="page-container">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <h1>User Management</h1>
        <button className="btn-primary" onClick={() => setShowForm(!showForm)}>
          {showForm ? "Cancel" : "Add User"}
        </button>
      </div>

      {error && <p className="form-error" role="alert">{error}</p>}
      {notice && <p className="form-notice" role="status">{notice}</p>}

      {resetFor && (
        <div style={{ border: "1px solid #ddd", padding: 16, marginBottom: 20, background: "#fafafa" }}>
          <h3 style={{ marginBottom: 12 }}>Reset password for {resetFor.email}</h3>
          <form onSubmit={handleReset}>
            <div style={{ marginBottom: 12 }}>
              <label htmlFor="reset-password">Temporary password (at least {PASSWORD_MIN} characters)</label>
              <input
                id="reset-password"
                type="password"
                value={resetPassword}
                onChange={(e) => setResetPassword(e.target.value)}
                autoComplete="new-password"
                minLength={PASSWORD_MIN}
                maxLength={128}
                required
              />
            </div>
            <div style={{ display: "flex", gap: 12 }}>
              <button type="submit" className="btn-primary" disabled={busy}>
                Reset password
              </button>
              <button type="button" onClick={() => setResetFor(null)}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      {showForm && (
        <div style={{ border: "1px solid #ddd", padding: 16, marginBottom: 20, background: "#fafafa" }}>
          <h3 style={{ marginBottom: 12 }}>New User</h3>
          <form onSubmit={handleAddUser}>
            <div style={{ marginBottom: 8 }}>
              <label htmlFor="new-email">Email</label>
              <input
                id="new-email"
                type="email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="user@penguwave.io"
                autoComplete="off"
                required
              />
            </div>
            <div style={{ marginBottom: 8 }}>
              <label htmlFor="new-password">Password (at least {PASSWORD_MIN} characters)</label>
              <input
                id="new-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                minLength={PASSWORD_MIN}
                maxLength={128}
                required
              />
            </div>
            <div style={{ marginBottom: 12 }}>
              <label htmlFor="new-role">Role</label>
              <select id="new-role" value={newRole} onChange={(e) => setNewRole(e.target.value as Role)}>
                {ROLES.map((role) => (
                  <option key={role} value={role}>
                    {role}
                  </option>
                ))}
              </select>
            </div>
            <button type="submit" className="btn-primary" disabled={busy}>
              Create User
            </button>
          </form>
        </div>
      )}

      {!users && !error && <p className="muted">Loading users…</p>}

      {users && (
        <table>
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {users.map((user) => {
              // Mirrors the server rule (admins can't change or delete themselves); the server enforces it.
              const isMe = user.id === me?.id;
              return (
                <tr key={user.id}>
                  <td>
                    {user.email}
                    {isMe && <span className="muted"> (you)</span>}
                  </td>
                  <td>
                    <select
                      aria-label={`Role for ${user.email}`}
                      value={user.role}
                      disabled={isMe || busy}
                      onChange={(e) => void run(() => api.updateUser(user.id, { role: e.target.value as Role }))}
                    >
                      {ROLES.map((role) => (
                        <option key={role} value={role}>
                          {role}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <span style={{ color: user.status === "active" ? "green" : "#999" }}>{user.status}</span>
                    {user.must_change_password && <span className="muted"> · must change password</span>}
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 12 }}>
                      <button
                        className="btn-link"
                        disabled={isMe || busy}
                        onClick={() =>
                          void run(() =>
                            api.updateUser(user.id, { status: user.status === "active" ? "disabled" : "active" })
                          )
                        }
                      >
                        {user.status === "active" ? "Disable" : "Enable"}
                      </button>
                      <button
                        className="btn-link"
                        disabled={isMe || busy}
                        onClick={() => {
                          setResetPassword("");
                          setResetFor(user);
                        }}
                      >
                        Reset password
                      </button>
                      <button className="btn-link danger" disabled={isMe || busy} onClick={() => handleDelete(user)}>
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {users && total > users.length && (
        <p className="muted">
          Showing {users.length} of {total} users.
        </p>
      )}
    </div>
  );
}
