import { createContext, useContext } from "react";
import type { User } from "../types";

export interface AuthState {
  /** undefined while the initial session check is running, null when signed out. */
  user: User | null | undefined;
  /** Something worth telling the user: the session ended, logout failed, or the server is down. */
  notice: string | null;
  /** True shortly before the idle sign-out; any activity (or "Stay signed in") clears it. */
  idleWarning: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  /** Replaces the user's password (throws ApiError on a wrong current one) and updates `user`. */
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
}

export const AuthContext = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error("useAuth must be used inside <AuthProvider>");
  return auth;
}
