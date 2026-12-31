import type { ReactNode } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import Navbar from "./components/Navbar";
import LoginModal from "./components/LoginModal";
import EventsPage from "./pages/EventsPage";
import UsersPage from "./pages/UsersPage";
import ChangePasswordPage from "./pages/ChangePasswordPage";
import NotFound from "./pages/NotFound";
import { useAuth } from "./auth/AuthContext";
import { ADMIN_ONLY_NOTICE, IDLE_WARNING } from "./notices";

/**
 * Route guard for admin-only pages: non-admins are sent to the events page with a short note
 * instead of a dead end. This is UX only: the backend answers 403 to non-admins regardless.
 */
function RequireAdmin({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  if (user?.role !== "admin") {
    return <Navigate to="/events" replace state={{ notice: ADMIN_ONLY_NOTICE }} />;
  }
  return children;
}

function App() {
  const { user, notice, idleWarning } = useAuth();
  const signedOut = user === null;

  return (
    <>
      {/* inert while signed out: Tab can't reach anything behind the login form. */}
      <div inert={signedOut}>
        <Navbar />
        <div className="container">
          {idleWarning && (
            <p className="form-notice idle-warning" role="alert">
              {IDLE_WARNING}{" "}
              {/* Any click counts as activity; the button just makes that obvious. */}
              <button type="button" className="btn-link">
                Stay signed in
              </button>
            </p>
          )}
          {/* Signed out, the login form shows the notice instead. */}
          {notice && user && (
            <p className="form-error" role="alert">
              {notice}
            </p>
          )}
          {user === undefined && <p className="muted">Loading…</p>}
          {/* The server answers 403 to everything else until an admin-chosen password is replaced. */}
          {user?.must_change_password && <ChangePasswordPage forced />}
          {user && !user.must_change_password && (
            <Routes>
              <Route path="/" element={<Navigate to="/events" replace />} />
              <Route path="/events" element={<EventsPage />} />
              <Route path="/account/password" element={<ChangePasswordPage />} />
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
      </div>
      {/* Signed out: nothing but the login form is rendered. */}
      {signedOut && <LoginModal />}
    </>
  );
}

export default App;
