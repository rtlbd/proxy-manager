import type { DnsLookup } from "@/hooks/useTools";

export type Tone = "good" | "bad" | "warn" | "info" | "muted";

/** "0.84 ms", "12.3 ms", "1.24 s" */
export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms < 10 ? ms.toFixed(2) : ms.toFixed(1)} ms`;
}

export function formatDate(unix: number | null | undefined): string {
  if (!unix) return "—";
  return new Date(unix * 1000).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
  });
}

/** Tone of an HTTP status code. */
export function statusTone(status: number | null | undefined): Tone {
  if (!status) return "bad";
  if (status < 300) return "good";
  if (status < 400) return "info";
  if (status < 500) return "warn";
  return "bad";
}

/** Tone of a DNS response code. */
export function rcodeTone(rcode: string | null | undefined): Tone {
  if (!rcode) return "bad";
  if (rcode === "NOERROR") return "good";
  if (rcode === "NXDOMAIN") return "warn";
  return "bad";
}

/** The records that answer the question, as one sorted line, e.g. "1.2.3.4, 5.6.7.8". */
export function answerKey(lookup: DnsLookup): string {
  const a = lookup.answer;
  if (!a) return "";
  if (a.answer.length === 0) return a.rcode === "NOERROR" ? "(NODATA)" : `(${a.rcode})`;
  return a.answer
    .map(r => (r.type === lookup.type ? r.data : `${r.type} ${r.data}`))
    .sort()
    .join(", ");
}

/** The value at fraction `p` (0–1) of sorted numbers, nearest-rank. */
export function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return NaN;
  const rank = Math.ceil(p * sorted.length);
  return sorted[Math.min(sorted.length, Math.max(1, rank)) - 1];
}

export interface DnsSummary {
  server_index: number;
  server: string;
  type: string;
  sent: number;
  /** Queries the server answered (any response code). */
  answered: number;
  /** Answered with NOERROR. */
  ok: number;
  min: number;
  avg: number;
  p95: number;
  max: number;
  /** Each different answer and how many times it came. */
  answers: { key: string; count: number }[];
  ttlMin: number | null;
  ttlMax: number | null;
}

/** Statistics per server and record type over every round run so far. */
export function summarize(rounds: DnsLookup[][]): DnsSummary[] {
  const groups = new Map<string, DnsLookup[]>();
  for (const round of rounds) {
    for (const l of round) {
      const key = `${l.server_index}\u0000${l.type}`;
      const list = groups.get(key);
      if (list) list.push(l);
      else groups.set(key, [l]);
    }
  }
  const out: DnsSummary[] = [];
  for (const list of groups.values()) {
    const answered = list.filter(l => l.answer);
    const times = answered.map(l => l.elapsed_ms).sort((a, b) => a - b);
    const counts = new Map<string, number>();
    for (const l of answered) {
      const k = answerKey(l);
      counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    const ttls = answered.flatMap(l => l.answer!.answer.map(r => r.ttl));
    out.push({
      server_index: list[0].server_index,
      server: list[0].server,
      type: list[0].type,
      sent: list.length,
      answered: answered.length,
      ok: answered.filter(l => l.answer!.rcode === "NOERROR").length,
      min: times.length ? times[0] : NaN,
      avg: times.length ? times.reduce((a, b) => a + b, 0) / times.length : NaN,
      p95: percentile(times, 0.95),
      max: times.length ? times[times.length - 1] : NaN,
      answers: [...counts.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count),
      ttlMin: ttls.length ? Math.min(...ttls) : null,
      ttlMax: ttls.length ? Math.max(...ttls) : null,
    });
  }
  // In the order asked: by server, then record type.
  return out;
}
