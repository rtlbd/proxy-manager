import i18n from "@/i18n";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errorDetail } from "@/lib/api";
import { toast } from "sonner";
import type { Host } from "@/hooks/useHosts";

export type ListenerState = "running" | "error" | "stopped";

export type HealthState = "unknown" | "up" | "down";

/** A destination's health while its forward runs. Times are Unix seconds. */
export interface Health {
  state: HealthState;
  /** Average response (DNS) or connect (TCP) time. */
  latency_ms: number | null;
  last_check: number | null;
  last_ok: number | null;
  last_error: string | null;
  /** When it last went up or down. */
  since: number | null;
  /** Client queries or connections, and how many failed here. */
  requests: number;
  failures: number;
}

export type Balance = "fastest" | "round_robin" | "failover";

export interface TargetAddr {
  host: string;
  port: number;
}

export interface Target extends TargetAddr {
  health: Health | null;
}

export interface SniRoute {
  pattern: string;
  /** The first destination. */
  forward_host: string;
  forward_port: number;
  targets: Target[];
}

export interface StreamStats {
  active: number;
  total: number;
  failed: number;
  bytes_in: number;
  bytes_out: number;
  last_at: number | null;
  /** UDP: the newest datagram from the destination. */
  last_reply: number | null;
}

export interface Stream {
  id: number;
  listen_port: number;
  protocol: "tcp" | "udp";
  /** The first default destination; empty when the stream only forwards by SNI. */
  forward_host: string | null;
  forward_port: number | null;
  targets: Target[];
  access_list_id: number | null;
  sni_routes: SniRoute[];
  balance: Balance;
  /** 0: no health checks. */
  health_check_secs: number;
  status: ListenerState;
  error: string | null;
  stats: StreamStats | null;
}

export interface StreamInput {
  listen_port: number;
  protocol: Stream["protocol"];
  targets: TargetAddr[];
  sni_routes: { pattern: string; targets: TargetAddr[] }[];
  balance: Balance;
  health_check_secs: number;
  access_list_id: number | null;
}

export type DnsUpstreamType = "udp" | "tcp" | "dot" | "doh";

export interface DnsUpstreamInput {
  upstream_type: DnsUpstreamType;
  /** Host or IP, or the https:// URL for DoH */
  upstream: string;
  upstream_port: number | null;
  tls_name: string | null;
}

export interface DnsUpstream extends DnsUpstreamInput {
  label: string;
  health: Health | null;
}

export interface DnsForward {
  id: number;
  listen_port: number;
  listen_protocol: "udp" | "tcp" | "both";
  upstreams: DnsUpstream[];
  balance: Balance;
  health_check_name: string;
  /** 0: no health checks. */
  health_check_secs: number;
  access_list_id: number | null;
  listeners: { protocol: "udp" | "tcp"; status: ListenerState; error: string | null }[];
}

export interface DnsForwardInput {
  listen_port: number;
  listen_protocol: DnsForward["listen_protocol"];
  upstreams: DnsUpstreamInput[];
  balance: Balance;
  health_check_name: string;
  health_check_secs: number;
  access_list_id: number | null;
}

/** Health and traffic change all the time: refresh lists every few seconds. */
const LIVE_REFRESH_MS = 5000;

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
    refetchInterval: LIVE_REFRESH_MS,
  });
}

/** Checks every destination of a TCP stream now. */
export function useCheckStream() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ port, protocol }: { port: number; protocol: Stream["protocol"] }): Promise<Stream> =>
      api.request(`/streams/${port}/${protocol}/check`, { method: "POST" }),
    onSuccess: (checked) => {
      queryClient.setQueryData<Stream[]>(["streams"], list => list?.map(s => (s.id === checked.id ? checked : s)));
      toast.success(i18n.t("messages.checked"));
    },
    onError: (error) => failed("messages.checkFailed", error),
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
      refreshFirewallSoon(queryClient);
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
      refreshFirewallSoon(queryClient);
    },
    onError: (error) => failed("messages.streamDeleteFailed", error),
  });
}

// --- DNS forwards ---

export function useDnsForwards() {
  return useQuery<DnsForward[]>({
    queryKey: ["dnsForwards"],
    queryFn: () => api.request("/dns-forwards"),
    refetchInterval: LIVE_REFRESH_MS,
  });
}

/** Checks every upstream of a DNS forward now. */
export function useCheckDnsForward() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (port: number): Promise<DnsForward> =>
      api.request(`/dns-forwards/${port}/check`, { method: "POST" }),
    onSuccess: (checked) => {
      queryClient.setQueryData<DnsForward[]>(["dnsForwards"], list => list?.map(f => (f.id === checked.id ? checked : f)));
      toast.success(i18n.t("messages.checked"));
    },
    onError: (error) => failed("messages.checkFailed", error),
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
      refreshFirewallSoon(queryClient);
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
      refreshFirewallSoon(queryClient);
    },
    onError: (error) => failed("messages.dnsForwardDeleteFailed", error),
  });
}

// --- Host firewall (ports of streams and DNS forwards) ---

export type FirewallState = "pending" | "ok" | "unavailable" | "error" | "off";

/** A chain proxy-manager puts its rules in. */
export interface FirewallLayer {
  kind: "ufw" | "iptables" | "nftables";
  /** e.g. "iptables-nft ufw-user-input" or "nft inet filter input". */
  chain: string;
  /** Ports allowed there, e.g. "853/tcp". */
  ports: string[];
}

export interface FirewallStatus {
  mode: "auto" | "off";
  state: FirewallState;
  message: string | null;
  /** Empty with state "ok": nothing blocks incoming connections. */
  layers: FirewallLayer[];
  /** Ports that should be open (the running listeners). */
  ports: string[];
  checked_at: number | null;
}

export function useFirewall() {
  return useQuery<FirewallStatus>({
    queryKey: ["firewall"],
    queryFn: () => api.request("/firewall"),
    refetchInterval: LIVE_REFRESH_MS,
  });
}

/** Checks the firewall now (e.g. after `ufw reload`). */
export function useSyncFirewall() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (): Promise<FirewallStatus> => api.request("/firewall/sync", { method: "POST" }),
    onSuccess: (status) => {
      queryClient.setQueryData(["firewall"], status);
      toast.success(i18n.t("messages.checked"));
    },
    onError: (error) => failed("messages.checkFailed", error),
  });
}

/** The firewall is updated just after a forward changes: look again shortly. */
function refreshFirewallSoon(queryClient: ReturnType<typeof useQueryClient>) {
  queryClient.invalidateQueries({ queryKey: ["firewall"] });
  setTimeout(() => queryClient.invalidateQueries({ queryKey: ["firewall"] }), 1500);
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
