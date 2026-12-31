import { Link, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";

export default function Navbar() {
  const location = useLocation();
  const { user, logout } = useAuth();

  return (
    <nav className="navbar">
      <div className="navbar-brand">
        <Link to="/events" style={{ textDecoration: "none", color: "inherit" }}>
          PenguWave 🐧
        </Link>
      </div>
      {user && (
        <div className="navbar-links">
          {/* Until an admin-chosen password is replaced, the change form is the only page. */}
          {!user.must_change_password && (
            <Link
              to="/events"
              className={location.pathname.startsWith("/events") ? "active" : ""}
            >
              Events
            </Link>
          )}
          {user.role === "admin" && !user.must_change_password && (
            <Link
              to="/users"
              className={location.pathname === "/users" ? "active" : ""}
            >
              Users
            </Link>
          )}
          {!user.must_change_password && (
            <Link
              to="/account/password"
              className={location.pathname === "/account/password" ? "active" : ""}
            >
              Change password
            </Link>
          )}
          <span className="navbar-user">
            {user.email} · {user.role}
          </span>
          <button onClick={logout} className="navbar-login-btn">
            Logout
          </button>
        </div>
      )}
    </nav>
  );
}
