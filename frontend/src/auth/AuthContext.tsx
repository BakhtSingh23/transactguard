import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ApiError, apiFetch, configureApiClient } from "../api/client";
import type { MeResponse, SessionResponse, User } from "../api/types";

interface AuthContextValue {
  user: User | null;
  permissions: string[];
  ready: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (merchantName: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [ready, setReady] = useState(false);
  const tokenRef = useRef<string | null>(null);
  const refreshInFlight = useRef<Promise<boolean> | null>(null);

  const setToken = useCallback((token: string | null) => {
    tokenRef.current = token;
  }, []);

  const loadIdentity = useCallback(async () => {
    const me = await apiFetch<MeResponse>("/api/v1/auth/me");
    setUser(me.user);
    setPermissions(me.permissions);
  }, []);

  const refresh = useCallback(async (): Promise<boolean> => {
    if (refreshInFlight.current) return refreshInFlight.current;
    const attempt = (async () => {
      try {
        const session = await apiFetch<SessionResponse>("/api/v1/auth/refresh", {
          method: "POST",
          retryOnAuth: false,
        });
        tokenRef.current = session.access_token;
        setUser(session.user);
        const me = await apiFetch<MeResponse>("/api/v1/auth/me");
        setPermissions(me.permissions);
        return true;
      } catch {
        tokenRef.current = null;
        setUser(null);
        setPermissions([]);
        return false;
      } finally {
        refreshInFlight.current = null;
      }
    })();
    refreshInFlight.current = attempt;
    return attempt;
  }, []);

  useEffect(() => {
    configureApiClient({
      getToken: () => tokenRef.current,
      setToken,
      refresh,
    });
  }, [refresh, setToken]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const restored = await refresh();
      if (!cancelled && !restored) setReady(true);
      if (!cancelled && restored) setReady(true);
    })();
    return () => {
      cancelled = true;
    };
  }, [refresh]);

  const login = useCallback(
    async (email: string, password: string) => {
      const session = await apiFetch<SessionResponse>("/api/v1/auth/login", {
        method: "POST",
        body: { email, password },
        retryOnAuth: false,
      });
      tokenRef.current = session.access_token;
      setUser(session.user);
      await loadIdentity();
    },
    [loadIdentity],
  );

  const register = useCallback(
    async (merchantName: string, email: string, password: string) => {
      const session = await apiFetch<SessionResponse>("/api/v1/auth/register", {
        method: "POST",
        body: { merchant_name: merchantName, email, password },
        retryOnAuth: false,
      });
      tokenRef.current = session.access_token;
      setUser(session.user);
      await loadIdentity();
    },
    [loadIdentity],
  );

  const logout = useCallback(async () => {
    try {
      await apiFetch<void>("/api/v1/auth/logout", { method: "POST", retryOnAuth: false });
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
    }
    tokenRef.current = null;
    setUser(null);
    setPermissions([]);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      permissions,
      ready,
      login,
      register,
      logout,
      can: (permission: string) => permissions.includes(permission),
    }),
    [user, permissions, ready, login, register, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
