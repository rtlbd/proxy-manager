import i18n from "@/i18n";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errorDetail } from "@/lib/api";
import { toast } from "sonner";

export interface Location {
  path: string;
  target: string;
  scheme: "http" | "https";
  rewrite?: boolean;
  verify_ssl?: boolean;
  upstream_sni?: string;
  connection_timeout_ms?: number | null;
  read_timeout_ms?: number | null;
  write_timeout_ms?: number | null;
  max_request_body_bytes?: number | null;
}

export interface Header {
  id: number;
  name: string;
  value: string;
  target: "request" | "response";
}

export interface Host {
  domain: string;
  target: string;
  scheme: "http" | "https";
  ssl_forced?: boolean;
  verify_ssl?: boolean;
  upstream_sni?: string;
  connection_timeout_ms?: number | null;
  read_timeout_ms?: number | null;
  write_timeout_ms?: number | null;
  max_request_body_bytes?: number | null;
  redirect_to?: string | null;
  redirect_status?: number;
  /** Append the request path and query to redirect_to (default true). */
  redirect_keep_path?: boolean;
  locations?: Location[];
  access_list_id?: number | null;
  headers?: Header[]; // Added headers field
}

export function useHosts() {
  return useQuery<Host[]>({
    queryKey: ["hosts"],
    queryFn: () => api.request("/hosts"),
  });
}

export function useAddHost() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (newHost: Partial<Host>) => 
      api.request("/hosts", { method: "POST", body: JSON.stringify(newHost) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.hostAdded"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: (error) => {
      const detail = errorDetail(error);
      toast.error(detail ? `${i18n.t("messages.hostAddFailed")}: ${detail}` : i18n.t("messages.hostAddFailed"));
    },
  });
}

export function useDeleteHost() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (domain: string) => 
      api.request(`/hosts/${domain}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.hostDeleted"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: () => toast.error(i18n.t("messages.hostDeleteFailed")),
  });
}

export function useAddLocation() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: ({ domain, location }: { domain: string, location: Location }) => 
            api.request(`/hosts/${domain}/locations`, { method: "POST", body: JSON.stringify(location) }),
        onSuccess: () => {
            toast.success(i18n.t("messages.locationAdded"));
            queryClient.invalidateQueries({ queryKey: ["hosts"] });
        },
        onError: () => toast.error(i18n.t("messages.locationAddFailed")),
    });
}

export function useDeleteLocation() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: ({ domain, path }: { domain: string, path: string }) => 
            api.request(`/hosts/${domain}/locations?path=${encodeURIComponent(path)}`, { method: "DELETE" }),
        onSuccess: () => {
            toast.success(i18n.t("messages.locationDeleted"));
            queryClient.invalidateQueries({ queryKey: ["hosts"] });
        },
        onError: () => toast.error(i18n.t("messages.locationDeleteFailed")),
    });
}

// New hooks for custom headers
export function useAddHostHeader() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ domain, header }: { domain: string, header: Omit<Header, 'id'> }) =>
      api.request(`/hosts/${domain}/headers`, { method: "POST", body: JSON.stringify(header) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.headerAdded"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: () => toast.error(i18n.t("messages.headerAddFailed")),
  });
}

export function useDeleteHostHeader() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ domain, headerId }: { domain: string, headerId: number }) =>
      api.request(`/hosts/${domain}/headers/${headerId}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.headerDeleted"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: () => toast.error(i18n.t("messages.headerDeleteFailed")),
  });
}
