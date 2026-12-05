import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Play, Plus, Square, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import {
  DNS_TYPES, MAX_DNS_QUERIES, MAX_DNS_SERVERS, MAX_DNS_TYPES, dnsLookup,
  type DnsLookup as Lookup, type DnsRecord, type DnsServer, type DnsServerKind,
} from "@/hooks/useTools";
import { ApiError, errorDetail } from "@/lib/api";
import { parsePort } from "@/lib/net";
import { cn } from "@/lib/utils";
import { ErrorBox, ToneBadge, Toggle } from "./common";
import { answerKey, formatMs, rcodeTone, summarize } from "./format";

const KINDS: DnsServerKind[] = ["system", "udp", "tcp", "dot", "doh"];
const MAX_ROUNDS = 50;
const MIN_INTERVAL_MS = 200;
/** Rows kept in the live log. */
const LOG_ROWS = 200;

interface ServerRow {
  type: DnsServerKind;
  host: string;
  port: string;
  tlsName: string;
}

const PRESETS: { id: string; row: ServerRow }[] = [
  { id: "cloudflare", row: { type: "udp", host: "1.1.1.1", port: "", tlsName: "" } },
  { id: "google", row: { type: "udp", host: "8.8.8.8", port: "", tlsName: "" } },
  { id: "quad9", row: { type: "udp", host: "9.9.9.9", port: "", tlsName: "" } },
  { id: "cloudflareDot", row: { type: "dot", host: "1.1.1.1", port: "", tlsName: "cloudflare-dns.com" } },
  { id: "googleDoh", row: { type: "doh", host: "https://dns.google/dns-query", port: "", tlsName: "" } },
];

function toServer(row: ServerRow): DnsServer {
  return {
    type: row.type,
    host: row.type === "system" ? "" : row.host.trim(),
    port: row.type === "system" || row.type === "doh" || row.port.trim() === "" ? null : parsePort(row.port),
    tls_name: row.type === "dot" && row.tlsName.trim() ? row.tlsName.trim() : null,
  };
}

/** An IPv4 or IPv6 address: the server makes it a PTR lookup. */
function isIpAddress(text: string) {
  const v = text.trim().replace(/^\[(.*)\]$/, "$1");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return v.split(".").every(o => Number(o) <= 255);
  return v.includes(":") && /^[0-9a-fA-F:.]+$/.test(v) && (v.match(/::/g) ?? []).length <= 1;
}

/** Waits, or stops waiting when the run is stopped. */
function sleep(ms: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    if (ms <= 0 || signal.aborted) return resolve();
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
    function done() {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    }
  });
}

export function DnsLookup() {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [types, setTypes] = useState<string[]>(["A"]);
  const [servers, setServers] = useState<ServerRow[]>([{ type: "system", host: "", port: "", tlsName: "" }]);
  const [dnssec, setDnssec] = useState(false);
  const [recursion, setRecursion] = useState(true);
  const [timeoutMs, setTimeoutMs] = useState("5000");
  const [quantity, setQuantity] = useState("1");
  const [intervalMs, setIntervalMs] = useState("1000");

  const [running, setRunning] = useState(false);
  const [done, setDone] = useState(0);
  const [total, setTotal] = useState(0);
  const [waiting, setWaiting] = useState<number | null>(null);
  const [rounds, setRounds] = useState<Lookup[][]>([]);
  const [asked, setAsked] = useState<{ name: string; reverse: boolean } | null>(null);
  const [error, setError] = useState("");
  const stopRef = useRef<AbortController | null>(null);

  // Stop a run when the page goes away.
  useEffect(() => () => stopRef.current?.abort(), []);

  const looksLikeIp = isIpAddress(name);
  const queries = servers.length * (looksLikeIp ? 1 : types.length);

  const problem = (() => {
    if (!name.trim()) return t('tools.dns.needName');
    if (!looksLikeIp && types.length === 0) return t('tools.dns.needType');
    for (const s of servers) {
      if (s.type !== "system" && !s.host.trim()) return t('tools.dns.needServer');
      if (s.type !== "system" && s.type !== "doh" && s.port.trim() !== "" && Number.isNaN(parsePort(s.port))) {
        return t('tools.badPort');
      }
    }
    if (queries > MAX_DNS_QUERIES) return t('tools.dns.tooMany', { max: MAX_DNS_QUERIES });
    const q = Number(quantity);
    if (!Number.isInteger(q) || q < 1 || q > MAX_ROUNDS) return t('tools.dns.badQuantity', { max: MAX_ROUNDS });
    const i = Number(intervalMs);
    if (q > 1 && (!Number.isFinite(i) || i < MIN_INTERVAL_MS)) return t('tools.dns.badInterval', { min: MIN_INTERVAL_MS });
    const tm = Number(timeoutMs);
    if (!Number.isInteger(tm) || tm < 500 || tm > 10000) return t('tools.badTimeout', { max: 10000 });
    return "";
  })();

  const toggleType = (type: string) => {
    setTypes(list => list.includes(type)
      ? list.filter(x => x !== type)
      : list.length >= MAX_DNS_TYPES ? list : [...list, type]);
  };

  const updateServer = (i: number, patch: Partial<ServerRow>) =>
    setServers(list => list.map((s, j) => (j === i ? { ...s, ...patch } : s)));

  const run = async () => {
    if (problem || running) return;
    const ctrl = new AbortController();
    stopRef.current = ctrl;
    const n = Number(quantity);
    const interval = Number(intervalMs);
    const input = {
      name: name.trim(),
      types,
      servers: servers.map(toServer),
      dnssec,
      recursion,
      timeout_ms: Number(timeoutMs),
    };
    setRounds([]);
    setAsked(null);
    setError("");
    setDone(0);
    setTotal(n);
    setRunning(true);
    try {
      let i = 0;
      while (i < n && !ctrl.signal.aborted) {
        const started = performance.now();
        try {
          const res = await dnsLookup(input, ctrl.signal);
          setAsked({ name: res.name, reverse: res.reverse });
          setRounds(r => [...r, res.results]);
          i += 1;
          setDone(i);
        } catch (e) {
          if (ctrl.signal.aborted) break;
          if (e instanceof ApiError && e.status === 429) {
            // Over the per-user limit: wait as the server says, then go on.
            const wait = e.retryAfter ?? 1;
            setWaiting(wait);
            await sleep(wait * 1000, ctrl.signal);
            setWaiting(null);
            continue;
          }
          setError(errorDetail(e) || t('tools.failed'));
          break;
        }
        if (i < n) await sleep(interval - (performance.now() - started), ctrl.signal);
      }
    } finally {
      setRunning(false);
      setWaiting(null);
      if (stopRef.current === ctrl) stopRef.current = null;
    }
  };

  const summary = useMemo(() => summarize(rounds), [rounds]);
  const latest = rounds.length ? rounds[rounds.length - 1] : [];
  const log = useMemo(() => {
    const rows: { round: number; lookup: Lookup }[] = [];
    for (let r = rounds.length - 1; r >= 0 && rows.length < LOG_ROWS; r--) {
      for (const lookup of rounds[r]) rows.push({ round: r + 1, lookup });
    }
    return rows.slice(0, LOG_ROWS);
  }, [rounds]);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>{t('tools.dns.title')}</CardTitle>
          <CardDescription>{t('tools.dns.description')}</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-5" onSubmit={e => { e.preventDefault(); run(); }}>
            <div className="grid gap-2">
              <Label htmlFor="dns-name">{t('tools.dns.name')}</Label>
              <Input id="dns-name" value={name} onChange={e => setName(e.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} />
              <p className="text-xs text-muted-foreground">{t('tools.dns.nameHint')}</p>
            </div>

            <div className="grid gap-2">
              <Label>{t('tools.dns.types', { max: MAX_DNS_TYPES })}</Label>
              <div className={cn("flex flex-wrap gap-1.5", looksLikeIp && "pointer-events-none opacity-50")} role="group" aria-label={t('tools.dns.typesLabel')}>
                {DNS_TYPES.map(type => {
                  const on = types.includes(type);
                  return (
                    <Button
                      key={type}
                      type="button"
                      size="sm"
                      variant={on ? "default" : "outline"}
                      aria-pressed={on}
                      disabled={!on && types.length >= MAX_DNS_TYPES}
                      onClick={() => toggleType(type)}
                      className="h-7 px-2.5 font-mono text-xs"
                    >
                      {type}
                    </Button>
                  );
                })}
              </div>
              {looksLikeIp && <p className="text-xs text-muted-foreground">{t('tools.dns.ptrHint')}</p>}
            </div>

            <div className="grid gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label>{t('tools.dns.servers', { max: MAX_DNS_SERVERS })}</Label>
                <div className="flex flex-wrap gap-2">
                  <Select
                    value=""
                    onValueChange={id => {
                      const p = PRESETS.find(x => x.id === id);
                      if (p && servers.length < MAX_DNS_SERVERS) setServers(list => [...list, { ...p.row }]);
                    }}
                    disabled={servers.length >= MAX_DNS_SERVERS}
                  >
                    <SelectTrigger className="h-8 w-auto gap-2 text-xs" aria-label={t('tools.dns.addPreset')}>
                      <SelectValue placeholder={t('tools.dns.addPreset')} />
                    </SelectTrigger>
                    <SelectContent>
                      {PRESETS.map(p => (
                        <SelectItem key={p.id} value={p.id}>{t(`tools.dns.presets.${p.id}`)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button
                    type="button" variant="outline" size="sm" className="h-8"
                    disabled={servers.length >= MAX_DNS_SERVERS}
                    onClick={() => setServers(list => [...list, { type: "udp", host: "", port: "", tlsName: "" }])}
                  >
                    <Plus className="mr-1 h-3.5 w-3.5" />{t('tools.dns.addServer')}
                  </Button>
                </div>
              </div>
              <div className="space-y-2">
                {servers.map((s, i) => (
                  <div key={i} className="grid gap-2 rounded-md border p-2 sm:grid-cols-[9rem_1fr_6rem_auto] sm:items-start">
                    <Select value={s.type} onValueChange={v => updateServer(i, { type: v as DnsServerKind })}>
                      <SelectTrigger aria-label={t('tools.dns.serverType')}><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {KINDS.map(k => <SelectItem key={k} value={k}>{t(`tools.dns.kinds.${k}`)}</SelectItem>)}
                      </SelectContent>
                    </Select>
                    {s.type === "system" ? (
                      <p className="self-center text-sm text-muted-foreground sm:col-span-2">{t('tools.dns.systemHint')}</p>
                    ) : (
                      <>
                        <div className="grid gap-2">
                          <Input
                            value={s.host}
                            onChange={e => updateServer(i, { host: e.target.value })}
                            placeholder={s.type === "doh" ? "https://cloudflare-dns.com/dns-query" : "1.1.1.1"}
                            aria-label={s.type === "doh" ? t('tools.dns.url') : t('tools.dns.server')}
                            autoComplete="off" spellCheck={false}
                          />
                          {s.type === "dot" && (
                            <Input
                              value={s.tlsName}
                              onChange={e => updateServer(i, { tlsName: e.target.value })}
                              placeholder={t('tools.dns.tlsNamePlaceholder')}
                              aria-label={t('tools.dns.tlsName')}
                              autoComplete="off" spellCheck={false}
                            />
                          )}
                        </div>
                        {s.type === "doh" ? <span className="hidden sm:block" /> : (
                          <Input
                            value={s.port}
                            onChange={e => updateServer(i, { port: e.target.value })}
                            placeholder={s.type === "dot" ? "853" : "53"}
                            inputMode="numeric"
                            aria-label={t('tools.portNumber')}
                          />
                        )}
                      </>
                    )}
                    <Button
                      type="button" variant="ghost" size="icon"
                      disabled={servers.length === 1}
                      onClick={() => setServers(list => list.filter((_, j) => j !== i))}
                      aria-label={t('common.delete')}
                    >
                      <Trash2 className="h-4 w-4 text-red-500" />
                    </Button>
                  </div>
                ))}
              </div>
              {servers.length > 1 && <p className="text-xs text-muted-foreground">{t('tools.dns.compareHint')}</p>}
            </div>

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
              <div className="grid gap-2">
                <Label htmlFor="dns-quantity">{t('tools.dns.quantity')}</Label>
                <Input id="dns-quantity" value={quantity} onChange={e => setQuantity(e.target.value)} inputMode="numeric" />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="dns-interval">{t('tools.dns.interval')}</Label>
                <Input id="dns-interval" value={intervalMs} onChange={e => setIntervalMs(e.target.value)} inputMode="numeric" disabled={quantity.trim() === "1"} />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="dns-timeout">{t('tools.timeout')}</Label>
                <Input id="dns-timeout" value={timeoutMs} onChange={e => setTimeoutMs(e.target.value)} inputMode="numeric" />
              </div>
              <div className="flex items-end pb-2">
                <Toggle id="dns-recursion" checked={recursion} onChange={setRecursion} label={t('tools.dns.recursion')} />
              </div>
              <div className="flex items-end pb-2">
                <Toggle id="dns-dnssec" checked={dnssec} onChange={setDnssec} label={t('tools.dns.dnssec')} />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              {running ? (
                <Button type="button" variant="destructive" onClick={() => stopRef.current?.abort()}>
                  <Square className="mr-2 h-4 w-4" />{t('tools.stop')}
                </Button>
              ) : (
                <Button type="submit" disabled={!!problem}>
                  <Play className="mr-2 h-4 w-4" />{t('tools.dns.run')}
                </Button>
              )}
              {running && (
                <span className="flex items-center gap-2 text-sm text-muted-foreground" aria-live="polite">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {waiting !== null ? t('tools.dns.waiting', { n: waiting }) : t('tools.dns.progress', { done, total })}
                </span>
              )}
              {!running && problem && name.trim() !== "" && <span className="text-sm text-amber-600 dark:text-amber-400">{problem}</span>}
              {!running && !problem && queries > 1 && (
                <span className="text-xs text-muted-foreground">{t('tools.dns.queriesPerRound', { n: queries })}</span>
              )}
            </div>
          </form>
        </CardContent>
      </Card>

      {error && <ErrorBox>{error}</ErrorBox>}

      {rounds.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('tools.dns.summary')}</CardTitle>
            <CardDescription>
              {asked?.reverse
                ? t('tools.dns.askedReverse', { name: asked.name })
                : t('tools.dns.rounds', { count: rounds.length })}
            </CardDescription>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('tools.dns.server')}</TableHead>
                  <TableHead>{t('tools.dns.type')}</TableHead>
                  <TableHead className="text-right">{t('tools.dns.answered')}</TableHead>
                  <TableHead className="text-right">{t('tools.dns.min')}</TableHead>
                  <TableHead className="text-right">{t('tools.dns.avg')}</TableHead>
                  <TableHead className="text-right">{t('tools.dns.p95')}</TableHead>
                  <TableHead className="text-right">{t('tools.dns.max')}</TableHead>
                  <TableHead>{t('tools.dns.answers')}</TableHead>
                  <TableHead>{t('tools.dns.ttl')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {summary.map(s => (
                  <TableRow key={`${s.server_index}-${s.type}`}>
                    <TableCell className="break-all font-mono text-xs">{s.server}</TableCell>
                    <TableCell><Badge variant="secondary" className="font-mono">{s.type}</Badge></TableCell>
                    <TableCell className="whitespace-nowrap text-right text-sm">
                      <span className={s.answered < s.sent ? "text-red-600 dark:text-red-400" : ""}>{s.answered}/{s.sent}</span>
                      {s.ok < s.answered && <span className="block text-xs text-muted-foreground">{t('tools.dns.noerror', { n: s.ok })}</span>}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right text-sm">{formatMs(s.min)}</TableCell>
                    <TableCell className="whitespace-nowrap text-right text-sm font-medium">{formatMs(s.avg)}</TableCell>
                    <TableCell className="whitespace-nowrap text-right text-sm">{formatMs(s.p95)}</TableCell>
                    <TableCell className="whitespace-nowrap text-right text-sm">{formatMs(s.max)}</TableCell>
                    <TableCell className="min-w-[12rem] text-xs">
                      {s.answers.length === 0 ? "—" : (
                        <div className="space-y-1">
                          {s.answers.length > 1 && <ToneBadge tone="warn">{t('tools.dns.distinct', { n: s.answers.length })}</ToneBadge>}
                          {s.answers.slice(0, 4).map(a => (
                            <div key={a.key} className="break-all font-mono">
                              {a.key}{s.answers.length > 1 && <span className="text-muted-foreground"> ×{a.count}</span>}
                            </div>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-sm">
                      {s.ttlMin === null ? "—" : s.ttlMin === s.ttlMax ? `${s.ttlMin}s` : `${s.ttlMin}–${s.ttlMax}s`}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {latest.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{rounds.length > 1 ? t('tools.dns.latest', { n: rounds.length }) : t('tools.dns.answer')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {latest.map((l, i) => <LookupDetails key={i} lookup={l} />)}
          </CardContent>
        </Card>
      )}

      {rounds.length > 1 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('tools.dns.log')}</CardTitle>
          </CardHeader>
          <CardContent className="max-h-[28rem] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>#</TableHead>
                  <TableHead>{t('tools.dns.server')}</TableHead>
                  <TableHead>{t('tools.dns.type')}</TableHead>
                  <TableHead>{t('tools.dns.rcode')}</TableHead>
                  <TableHead className="text-right">{t('tools.time')}</TableHead>
                  <TableHead>{t('tools.dns.answers')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {log.map(({ round, lookup }, i) => (
                  <TableRow key={`${round}-${i}`}>
                    <TableCell className="text-xs text-muted-foreground">{round}</TableCell>
                    <TableCell className="break-all font-mono text-xs">{lookup.server}</TableCell>
                    <TableCell className="font-mono text-xs">{lookup.type}</TableCell>
                    <TableCell>
                      {lookup.answer
                        ? <ToneBadge tone={rcodeTone(lookup.answer.rcode)}>{lookup.answer.rcode}</ToneBadge>
                        : <ToneBadge tone="bad">{t('tools.dns.noAnswer')}</ToneBadge>}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right text-xs">{formatMs(lookup.elapsed_ms)}</TableCell>
                    <TableCell className="break-all font-mono text-xs">{lookup.answer ? answerKey(lookup) : lookup.error}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function RecordTable({ records }: { records: DnsRecord[] }) {
  const { t } = useTranslation();
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b text-left text-muted-foreground">
            <th className="px-2 py-1.5 font-medium">{t('tools.dns.recordName')}</th>
            <th className="px-2 py-1.5 font-medium">{t('tools.dns.ttl')}</th>
            <th className="px-2 py-1.5 font-medium">{t('tools.dns.type')}</th>
            <th className="px-2 py-1.5 font-medium">{t('tools.dns.data')}</th>
          </tr>
        </thead>
        <tbody>
          {records.map((r, i) => (
            <tr key={i} className="border-b align-top last:border-b-0">
              <td className="break-all px-2 py-1.5 font-mono">{r.name}</td>
              <td className="px-2 py-1.5 font-mono">{r.ttl}</td>
              <td className="px-2 py-1.5 font-mono">{r.type}</td>
              <td className="break-all px-2 py-1.5 font-mono">{r.data}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** One query: the response code, flags and records, or why it failed. */
function LookupDetails({ lookup }: { lookup: Lookup }) {
  const { t } = useTranslation();
  const a = lookup.answer;
  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="break-all font-mono text-sm">{lookup.server}</span>
        <Badge variant="secondary" className="font-mono">{lookup.type}</Badge>
        {a ? <ToneBadge tone={rcodeTone(a.rcode)}>{a.rcode}</ToneBadge> : <ToneBadge tone="bad">{t('tools.dns.noAnswer')}</ToneBadge>}
        <span className="text-xs text-muted-foreground">{formatMs(lookup.elapsed_ms)}</span>
        {a && <span className="text-xs text-muted-foreground">{t('tools.dns.size', { n: a.size })}</span>}
        {a && a.flags.length > 0 && (
          <span className="font-mono text-xs text-muted-foreground" title={t('tools.dns.flagsHint')}>
            {t('tools.dns.flags')}: {a.flags.join(" ")}
          </span>
        )}
        {a?.flags.includes("ad") && <ToneBadge tone="good">{t('tools.dns.authenticated')}</ToneBadge>}
        {a?.flags.includes("tc") && <ToneBadge tone="warn">{t('tools.dns.truncated')}</ToneBadge>}
      </div>
      {lookup.error && <ErrorBox>{lookup.error}</ErrorBox>}
      {a && a.answer.length > 0 && <RecordTable records={a.answer} />}
      {a && a.answer.length === 0 && (
        <p className="text-sm text-muted-foreground">
          {a.rcode === "NOERROR" ? t('tools.dns.nodata') : a.rcode === "NXDOMAIN" ? t('tools.dns.nxdomain') : t('tools.dns.noRecords')}
        </p>
      )}
      {a && a.answer.length === 0 && a.authority.length > 0 && (
        <div className="space-y-1">
          <div className="text-xs text-muted-foreground">{t('tools.dns.authority')}</div>
          <RecordTable records={a.authority} />
        </div>
      )}
      {a?.edns && a.edns.errors.length > 0 && (
        <div className="space-y-1">
          <div className="text-xs text-muted-foreground">{t('tools.dns.ede')}</div>
          {a.edns.errors.map((e, i) => <div key={i} className="break-words font-mono text-xs text-amber-700 dark:text-amber-400">{e}</div>)}
        </div>
      )}
    </div>
  );
}
