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
