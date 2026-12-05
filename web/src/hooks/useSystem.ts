import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";

export interface SystemInfo {
  collected_at: number;
  os: {
    name: string;
    version: string;
    kernel: string;
    hostname: string;
    arch: string;
    uptime_secs: number;
    boot_time: number;
    container: string | null;
  };
  cpu: {
    brand: string;
    logical_cores: number;
    physical_cores: number | null;
    frequency_mhz: number;
    usage_percent: number;
    per_core_percent: number[];
    load_average: [number, number, number];
  };
  memory: {
    total: number;
    used: number;
    available: number;
    swap_total: number;
    swap_used: number;
    limit: number | null;
    limit_used: number | null;
  };
  disks: { mount_point: string; file_system: string; total: number; available: number; read_only: boolean }[];
  networks: {
    name: string;
    mac: string;
    addresses: string[];
    received_total: number;
    transmitted_total: number;
    received_rate: number;
    transmitted_rate: number;
  }[];
  process: {
    pid: number;
    version: string;
    started_at: number;
    uptime_secs: number;
    memory: number;
    virtual_memory: number;
    cpu_percent: number;
    threads: number | null;
    open_files: number | null;
    open_files_limit: number | null;
  } | null;
  ports: { dashboard: number; http: number; https: number; forwards: string[] };
  settings: {
    log_level: string;
    trusted_proxies: number;
    blocked_ips: number;
    acme_email: string | null;
    jwt_secret_set: boolean;
    upstream_body_throttle_ms: string | null;
  };
  storage: { data_dir: string; database_bytes: number; certificates_bytes: number; logs_bytes: number };
  counts: {
    hosts: number;
    redirects: number;
    streams: number;
    dns_forwards: number;
    access_lists: number;
    users: number;
    certificates: number;
  };
}

export interface UsagePoint {
  time: number;
  cpu: number;
  memory: number;
}

export interface SystemData {
  info: SystemInfo;
  /** CPU and memory use over the last few minutes, oldest first. */
  history: UsagePoint[];
}

const HISTORY_POINTS = 60;
const KEY = ["system"];

/** Memory in use and available to use: inside the container limit when there is one. */
export function memoryUse(info: SystemInfo) {
  const { limit, limit_used, used, total } = info.memory;
  return limit ? { used: limit_used ?? 0, total: limit } : { used, total };
}

export function useSystem() {
  const queryClient = useQueryClient();
  return useQuery<SystemData>({
    queryKey: KEY,
    queryFn: async () => {
      const info: SystemInfo = await api.request("/system");
      const previous = queryClient.getQueryData<SystemData>(KEY)?.history ?? [];
      const mem = memoryUse(info);
      const point = {
        time: info.collected_at,
        cpu: Math.round(info.cpu.usage_percent * 10) / 10,
        memory: mem.total ? Math.round((mem.used / mem.total) * 1000) / 10 : 0,
      };
      const history = previous.at(-1)?.time === point.time ? previous : [...previous, point].slice(-HISTORY_POINTS);
      return { info, history };
    },
    refetchInterval: 3000,
    retry: 3,
  });
}
