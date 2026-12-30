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
          <Link
            to="/events"
            className={location.pathname.startsWith("/events") ? "active" : ""}
          >
            Events
          </Link>
          {user.role === "admin" && (
            <Link
              to="/users"
              className={location.pathname === "/users" ? "active" : ""}
            >
              Users
            </Link>
          )}
          <span className="navbar-user">
            {user.email} · {user.role}
          </span>
          <button onClick={() => void logout()} className="navbar-login-btn">
            Logout
          </button>
        </div>
      )}
    </nav>
  );
}
