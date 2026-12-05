import i18n from "@/i18n";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errorDetail } from "@/lib/api";
import { toast } from "sonner";
import type { Host } from "@/hooks/useHosts";

export type ListenerState = "running" | "error" | "stopped";

export interface SniRoute {
  pattern: string;
  forward_host: string;
  forward_port: number;
}

export interface Stream {
  id: number;
  listen_port: number;
  protocol: "tcp" | "udp";
  /** Default target; empty when the stream only forwards by SNI. */
  forward_host: string | null;
  forward_port: number | null;
  access_list_id: number | null;
  sni_routes: SniRoute[];
  status: ListenerState;
  error: string | null;
}

export type StreamInput = Omit<Stream, "id" | "status" | "error">;

export type DnsUpstreamType = "udp" | "tcp" | "dot" | "doh";

export interface DnsForward {
  id: number;
  listen_port: number;
  listen_protocol: "udp" | "tcp" | "both";
  upstream_type: DnsUpstreamType;
  /** Host or IP, or the https:// URL for DoH */
  upstream: string;
  upstream_port: number | null;
  tls_name: string | null;
  access_list_id: number | null;
  listeners: { protocol: "udp" | "tcp"; status: ListenerState; error: string | null }[];
}

export type DnsForwardInput = Omit<DnsForward, "id" | "listeners">;

/** "Failed to add stream: Port 53/tcp could not be opened: ..." */
function failed(key: string, error: unknown) {
  const detail = errorDetail(error);
  toast.error(detail ? `${i18n.t(key)}: ${detail}` : i18n.t(key));
}

// --- Streams (port forwarding) ---

export function useStreams() {
  return useQuery<Stream[]>({
    queryKey: ["streams"],
    queryFn: () => api.request("/streams"),
  });
}

export function useSaveStream() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (stream: StreamInput) =>
      api.request("/streams", { method: "POST", body: JSON.stringify(stream) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.streamAdded"));
      queryClient.invalidateQueries({ queryKey: ["streams"] });
    },
    onError: (error) => failed("messages.streamAddFailed", error),
  });
}

export function useDeleteStream() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ port, protocol }: { port: number; protocol: Stream["protocol"] }) =>
      api.request(`/streams/${port}/${protocol}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.streamDeleted"));
      queryClient.invalidateQueries({ queryKey: ["streams"] });
    },
    onError: (error) => failed("messages.streamDeleteFailed", error),
  });
}

// --- DNS forwards ---

export function useDnsForwards() {
  return useQuery<DnsForward[]>({
    queryKey: ["dnsForwards"],
    queryFn: () => api.request("/dns-forwards"),
  });
}

export function useSaveDnsForward() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (forward: DnsForwardInput) =>
      api.request("/dns-forwards", { method: "POST", body: JSON.stringify(forward) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.dnsForwardSaved"));
      queryClient.invalidateQueries({ queryKey: ["dnsForwards"] });
    },
    onError: (error) => failed("messages.dnsForwardSaveFailed", error),
  });
}

export function useDeleteDnsForward() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (port: number) => api.request(`/dns-forwards/${port}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.dnsForwardDeleted"));
      queryClient.invalidateQueries({ queryKey: ["dnsForwards"] });
    },
    onError: (error) => failed("messages.dnsForwardDeleteFailed", error),
  });
}

// --- Redirects (hosts with a redirect URL) ---

export function useSaveRedirect() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (host: Partial<Host>) =>
      api.request("/hosts", { method: "POST", body: JSON.stringify(host) }),
    onSuccess: () => {
      toast.success(i18n.t("messages.redirectSaved"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: (error) => failed("messages.redirectSaveFailed", error),
  });
}

export function useDeleteRedirect() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (domain: string) =>
      api.request(`/hosts/${encodeURIComponent(domain)}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success(i18n.t("messages.redirectDeleted"));
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: (error) => failed("messages.redirectDeleteFailed", error),
  });
}
