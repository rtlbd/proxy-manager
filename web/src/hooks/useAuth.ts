import { createContext, useContext } from "react";
import type { User } from "@/hooks/useUsers";

/** Signed-in user and what they are allowed to do. */
export interface AuthContextType {
  user: User | null | undefined;
  isAdmin: boolean;
  canManageHosts: boolean;
  isLoading: boolean;
}

export const AuthContext = createContext<AuthContextType>({
  user: null,
  isAdmin: false,
  canManageHosts: false,
  isLoading: true,
});

export const useAuth = () => useContext(AuthContext);
