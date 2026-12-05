import { api } from "@/lib/api";

// ---------------------------------------------------------------- DNS lookup

/** Record types the DNS lookup can ask for (ANY is not offered). */
export const DNS_TYPES = [
  "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "PTR", "DS", "DNSKEY", "HTTPS",
] as const;
export const MAX_DNS_TYPES = 4;
export const MAX_DNS_SERVERS = 6;
export const MAX_DNS_QUERIES = 12;

export type DnsServerKind = "system" | "udp" | "tcp" | "dot" | "doh";

export interface DnsServer {
  type: DnsServerKind;
  /** Host or IP address, or for "doh" the https:// URL */
  host: string;
  port: number | null;
  tls_name: string | null;
}

export interface DnsRecord {
  name: string;
  type: string;
  class: string;
  ttl: number;
  data: string;
}

export interface DnsAnswer {
  id: number;
  rcode: string;
  flags: string[];
  question: DnsRecord[];
  answer: DnsRecord[];
  authority: DnsRecord[];
  additional: DnsRecord[];
  edns: { udp_size: number; version: number; dnssec_ok: boolean; errors: string[] } | null;
  size: number;
}

export interface DnsLookup {
  server_index: number;
  /** e.g. "udp://1.1.1.1:53" or "system (127.0.0.53)" */
  server: string;
  type: string;
  elapsed_ms: number;
  answer: DnsAnswer | null;
  error: string | null;
}

export interface DnsLookupResult {
  /** The name asked, in ASCII; an IP address becomes its reverse name. */
  name: string;
  reverse: boolean;
  results: DnsLookup[];
}

export interface DnsLookupInput {
  name: string;
  types: string[];
  servers: DnsServer[];
  dnssec: boolean;
  recursion: boolean;
  timeout_ms: number;
}

export function dnsLookup(input: DnsLookupInput, signal?: AbortSignal): Promise<DnsLookupResult> {
  return api.request("/tools/dns", { method: "POST", body: JSON.stringify(input), signal });
}

// ---------------------------------------------------------------- Port check

export interface PortAttempt {
  address: string;
  result: "open" | "refused" | "timeout" | "unreachable" | "error";
  elapsed_ms: number;
  error: string | null;
}

export interface PortReport {
  host: string;
  port: number;
  resolve_ms: number | null;
  open: boolean;
  attempts: PortAttempt[];
}

/** A failure that is the answer (e.g. the name does not resolve). */
export interface ToolFailure {
  error: string;
}

export function isFailure(value: unknown): value is ToolFailure {
  return typeof value === "object" && value !== null && Object.keys(value).length === 1 && "error" in value;
}

export function portCheck(input: { host: string; port: number; timeout_ms: number }): Promise<PortReport | ToolFailure> {
  return api.request("/tools/port", { method: "POST", body: JSON.stringify(input) });
}

// ---------------------------------------------------------------- HTTP tester

export const HTTP_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;

export interface CertInfo {
  subject: string;
  common_name: string | null;
  issuer: string;
  issuer_common_name: string | null;
  sans: string[];
  not_before: number;
  not_after: number;
  days_left: number;
  serial: string;
  signature_algorithm: string;
  key: string;
  sha256: string;
  is_ca: boolean;
  self_signed: boolean;
}

export interface HttpHop {
  url: string;
  method: string;
  address: string | null;
  status: number | null;
  reason: string | null;
  version: string | null;
  headers: [string, string][];
  tls: {
    protocol: string;
    cipher: string;
    trusted: boolean;
    verify_error: string | null;
    certificate: CertInfo | null;
  } | null;
  timing: {
    dns_ms: number | null;
    connect_ms: number | null;
    tls_ms: number | null;
    wait_ms: number | null;
    body_ms: number | null;
    total_ms: number;
  };
  body: string | null;
  body_bytes: number;
  body_truncated: boolean;
  body_binary: boolean;
  redirect_to: string | null;
  error: string | null;
  error_kind: "refused" | "timeout" | "unreachable" | "tls" | "dns" | "error" | null;
}

export interface HttpReport {
  hops: HttpHop[];
  too_many_redirects: boolean;
}

export interface HttpInput {
  url: string;
  method: string;
  headers: { name: string; value: string }[];
  body: string | null;
  connect_to: string | null;
  follow_redirects: boolean;
  verify_tls: boolean;
  timeout_ms: number;
}

export function httpTest(input: HttpInput): Promise<HttpReport | ToolFailure> {
  return api.request("/tools/http", { method: "POST", body: JSON.stringify(input) });
}

// ---------------------------------------------------------------- TLS inspector

export interface TlsReport {
  host: string;
  port: number;
  sni: string | null;
  address: string;
  resolve_ms: number | null;
  connect_ms: number;
  handshake_ms: number;
  protocol: string;
  cipher: string;
  alpn: string | null;
  trusted: boolean;
  verify_error: string | null;
  name_matches: boolean;
  chain: CertInfo[];
}

export function tlsInspect(input: { host: string; port: number; sni: string | null; timeout_ms: number }): Promise<TlsReport | ToolFailure> {
  return api.request("/tools/tls", { method: "POST", body: JSON.stringify(input) });
}

// ---------------------------------------------------------------- Pre-flight

export type CheckStatus = "pass" | "warn" | "fail" | "info" | "skip";

export interface PreflightCheck {
  id: "name" | "dns" | "server_ip" | "points_here" | "caa" | "http01" | "certificate" | "host";
  status: CheckStatus;
  // The shape depends on the check.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  detail: Record<string, any>;
}

export interface PreflightReport {
  domain: string;
  wildcard: boolean;
  ready: boolean;
  checks: PreflightCheck[];
}

export function preflight(domain: string): Promise<PreflightReport> {
  return api.request("/tools/preflight", { method: "POST", body: JSON.stringify({ domain }) });
}

// ---------------------------------------------------------------- Route tester

export type RouteOutcome =
  "blocked" | "acme" | "not_found" | "force_https" | "redirect" | "forbidden" | "auth" | "no_targets" | "proxy";

export interface RouteReport {
  url: string;
  scheme: string;
  host: string;
  path: string;
  query: string | null;
  client_ip: string | null;
  blocked: boolean;
  acme: boolean;
  host_found: boolean;
  suggestions: string[];
  force_https: string | null;
  redirect: { status: number; location: string } | null;
  access: {
    id: number;
    name: string | null;
    ip_rules: number;
    ip_result: "allowed" | "denied" | "no_rules";
    matched_rule: [string, string] | null;
    client_ip_unknown: boolean;
    basic_auth_users: number;
  } | null;
  location: string | null;
  upstream: {
    scheme: string;
    targets: { target: string; url: string }[];
    path: string;
    rewritten: boolean;
    verify_tls: boolean;
    sni: string | null;
    connect_timeout_ms: number;
    read_timeout_ms: number | null;
    write_timeout_ms: number | null;
    max_body_bytes: number | null;
    request_headers: [string, string][];
    response_headers: [string, string][];
  } | null;
  certificate: { name: string; not_after: number | null; days_left: number | null; covers_host: boolean } | null;
  outcome: { kind: RouteOutcome; status: number | null; location: string | null };
}

export function routeTest(input: { url: string; client_ip: string | null }): Promise<RouteReport> {
  return api.request("/tools/route", { method: "POST", body: JSON.stringify(input) });
}
