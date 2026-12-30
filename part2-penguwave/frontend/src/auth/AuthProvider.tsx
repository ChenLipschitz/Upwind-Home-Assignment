import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api } from "../api";
import type { User } from "../types";
import { AuthContext } from "./AuthContext";

export default function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null | undefined>(undefined);

  useEffect(() => {
    // The session lives in an HttpOnly cookie, so ask the server who we are.
    api.me().then(setUser, () => setUser(null));
    api.setUnauthorizedListener(() => setUser(null));
    return () => api.setUnauthorizedListener(null);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const { user } = await api.login(email, password);
    setUser(user);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
    }
  }, []);

  const value = useMemo(() => ({ user, login, logout }), [user, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
