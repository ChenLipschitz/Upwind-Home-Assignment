import type { ReactNode } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import Navbar from "./components/Navbar";
import LoginModal from "./components/LoginModal";
import EventsPage from "./pages/EventsPage";
import UsersPage from "./pages/UsersPage";
import NotFound from "./pages/NotFound";
import { useAuth } from "./auth/AuthContext";

/**
 * Route guard for admin-only pages. This is UX only: the backend answers 403 to non-admins
 * regardless of what the browser shows.
 */
function RequireAdmin({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  if (user?.role !== "admin") {
    return (
      <div className="page-container">
        <h1>Not authorized</h1>
        <p>Only administrators can manage users.</p>
      </div>
    );
  }
  return children;
}

function App() {
  const { user } = useAuth();

  return (
    <>
      <Navbar />
      <div className="container">
        {user === undefined && <p className="muted">Loading…</p>}
        {user && (
          <Routes>
            <Route path="/" element={<Navigate to="/events" replace />} />
            <Route path="/events" element={<EventsPage />} />
            <Route
              path="/users"
              element={
                <RequireAdmin>
                  <UsersPage />
                </RequireAdmin>
              }
            />
            <Route path="*" element={<NotFound />} />
          </Routes>
        )}
      </div>
      {/* Signed out: nothing but the login form is rendered. */}
      {user === null && <LoginModal />}
    </>
  );
}

export default App;
