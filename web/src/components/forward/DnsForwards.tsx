import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Activity, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { useAccessListName } from "@/hooks/useAccessLists";
import { useCheckDnsForward, useDeleteDnsForward, useDnsForwards, useSaveDnsForward } from "@/hooks/useForward";
import type { Balance, DnsForward, DnsForwardInput, DnsUpstream, DnsUpstreamInput, DnsUpstreamType } from "@/hooks/useForward";
import { hostPort, parsePort } from "@/lib/net";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import {
  AccessListField, BalanceField, BalanceSummary, CheckIntervalField, HealthLine, ListenerBadge,
} from "./shared";
import { FirewallMark, FirewallNotice } from "./Firewall";

const TYPE_LABELS: Record<DnsUpstreamType, string> = {
  dot: "DoT",
  doh: "DoH",
  udp: "UDP",
  tcp: "TCP",
};

const DEFAULT_PORT: Record<DnsUpstreamType, number> = { dot: 853, doh: 443, udp: 53, tcp: 53 };

/** Well-known public resolvers, to fill the form in one click. */
const PRESETS: { name: string; dot: { host: string; tlsName: string }; doh: string }[] = [
  { name: "Cloudflare", dot: { host: "1.1.1.1", tlsName: "cloudflare-dns.com" }, doh: "https://cloudflare-dns.com/dns-query" },
  { name: "Google", dot: { host: "dns.google", tlsName: "" }, doh: "https://dns.google/dns-query" },
  { name: "Quad9", dot: { host: "dns.quad9.net", tlsName: "" }, doh: "https://dns.quad9.net/dns-query" },
];

const MAX_UPSTREAMS = 8;
const DEFAULT_CHECK_NAME = "example.com";

interface UpstreamDraft {
  type: DnsUpstreamType;
  upstream: string;
  upstreamPort: string;
  tlsName: string;
}

interface DnsDraft {
  listenPort: string;
  listenProtocol: DnsForward["listen_protocol"];
  upstreams: UpstreamDraft[];
  balance: Balance;
  checkName: string;
  checkSecs: number;
  accessListId: number | null;
}

const blankUpstream = (): UpstreamDraft => ({ type: "dot", upstream: "", upstreamPort: "", tlsName: "" });

const emptyDraft: DnsDraft = {
  listenPort: "53",
  listenProtocol: "both",
  upstreams: [blankUpstream()],
  balance: "fastest",
  checkName: DEFAULT_CHECK_NAME,
  checkSecs: 10,
  accessListId: null,
};

function toUpstreamDraft(u: DnsUpstream): UpstreamDraft {
  return {
    type: u.upstream_type,
    upstream: u.upstream,
    upstreamPort: u.upstream_port === null || u.upstream_port === DEFAULT_PORT[u.upstream_type] ? "" : String(u.upstream_port),
    tlsName: u.tls_name && u.tls_name !== u.upstream ? u.tls_name : "",
  };
}

function toDraft(f: DnsForward): DnsDraft {
  return {
    listenPort: String(f.listen_port),
    listenProtocol: f.listen_protocol,
    upstreams: f.upstreams.map(toUpstreamDraft),
    balance: f.balance,
    checkName: f.health_check_name,
    checkSecs: f.health_check_secs,
    accessListId: f.access_list_id,
  };
}

function upstreamLabel(u: DnsUpstream) {
  if (u.upstream_type === "doh") return u.upstream;
  const addr = hostPort(u.upstream, u.upstream_port);
  return u.upstream_type === "dot" && u.tls_name && u.tls_name !== u.upstream ? `${addr} (${u.tls_name})` : addr;
}

export function DnsForwards() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: forwards, isLoading, isFetching, refetch } = useDnsForwards();
  const deleteForward = useDeleteDnsForward();
  const checkForward = useCheckDnsForward();
  const accessListName = useAccessListName();
  const [editing, setEditing] = useState<DnsForward | null>(null);
  const [open, setOpen] = useState(false);

  const remove = (f: DnsForward) => {
    if (!confirm(t('dnsForward.deleteConfirm', { port: f.listen_port }))) return;
    deleteForward.mutate(f.listen_port);
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
          <div>
            <CardTitle>{t('dnsForward.title')}</CardTitle>
            <CardDescription>{t('dnsForward.description')}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="icon" onClick={() => refetch()} disabled={isFetching} aria-label={t('common.refresh')}>
              <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
            </Button>
            {canManageHosts && (
              <Button onClick={() => { setEditing(null); setOpen(true); }}>
                <Plus className="mr-2 h-4 w-4" />{t('dnsForward.add')}
              </Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <FirewallNotice />
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('dnsForward.listen')}</TableHead>
              <TableHead>{t('dnsForward.upstream')}</TableHead>
              <TableHead>{t('forward.accessList')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {forwards?.map(f => (
              <TableRow key={f.id}>
                <TableCell>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">:{f.listen_port}</span>
                    {f.listeners.map(l => <Badge key={l.protocol} variant="outline">{l.protocol.toUpperCase()}</Badge>)}
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex min-w-0 flex-col gap-1">
                    {f.upstreams.map(u => (
                      <div key={u.label} className="flex min-w-0 items-start gap-2">
                        <Badge variant="secondary" className="shrink-0 text-[11px]">{TYPE_LABELS[u.upstream_type]}</Badge>
                        <div className="min-w-0 font-mono text-sm">
                          <HealthLine health={u.health}>{upstreamLabel(u)}</HealthLine>
                        </div>
                      </div>
                    ))}
                    <BalanceSummary balance={f.balance} checkSecs={f.health_check_secs} many={f.upstreams.length > 1} />
                  </div>
                </TableCell>
                <TableCell className="text-sm">{accessListName(f.access_list_id) ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell>
                  <div className="flex flex-col gap-1">
                    {f.listeners.map(l => (
                      <ListenerBadge key={l.protocol} status={l.status} error={l.error} label={l.protocol.toUpperCase()} />
                    ))}
                    <FirewallMark
                      ports={f.listeners.filter(l => l.status === "running").map(l => `${f.listen_port}/${l.protocol}`)}
                    />
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  {canManageHosts && (
                    <div className="flex justify-end gap-1">
                      {f.listeners.some(l => l.status === "running") && (
                        <Button variant="ghost" size="icon" title={t('health.checkNow')} aria-label={t('health.checkNow')}
                          disabled={checkForward.isPending} onClick={() => checkForward.mutate(f.listen_port)}>
                          <Activity className={`h-4 w-4 ${checkForward.isPending && checkForward.variables === f.listen_port ? 'animate-pulse' : ''}`} />
                        </Button>
                      )}
                      <Button variant="ghost" size="icon" onClick={() => { setEditing(f); setOpen(true); }} aria-label={t('common.edit')}>
                        <Pencil className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="icon" onClick={() => remove(f)} aria-label={t('common.delete')}>
                        <Trash2 className="h-4 w-4 text-red-500" />
                      </Button>
                    </div>
                  )}
                </TableCell>
              </TableRow>
            ))}
            {!isLoading && (!forwards || forwards.length === 0) && (
              <TableRow>
                <TableCell colSpan={5} className="h-24 text-center text-muted-foreground">{t('dnsForward.empty')}</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </CardContent>
      {open && (
        <DnsDialog key={editing ? editing.listen_port : "new"} forward={editing} onClose={() => setOpen(false)} />
      )}
    </Card>
  );
}

/** One upstream: type, public resolver presets, server or URL, port and TLS name. */
function UpstreamEditor({ value, onChange, onRemove, index }: {
  value: UpstreamDraft;
  onChange: (v: UpstreamDraft) => void;
  onRemove: (() => void) | null;
  index: number;
}) {
  const { t } = useTranslation();
  const set = (patch: Partial<UpstreamDraft>) => onChange({ ...value, ...patch });
  const isDoh = value.type === "doh";
  const id = `dns-up-${index}`;

  const applyPreset = (name: string) => {
    const preset = PRESETS.find(p => p.name === name);
    if (!preset) return;
    if (isDoh) set({ upstream: preset.doh, upstreamPort: "", tlsName: "" });
    else set({ type: "dot", upstream: preset.dot.host, upstreamPort: "", tlsName: preset.dot.tlsName });
  };

  return (
    <div className="grid gap-3 rounded-md border p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-medium">{t('dnsForward.upstreamNo', { n: index + 1 })}</span>
        {onRemove && (
          <Button type="button" variant="ghost" size="icon" aria-label={t('dnsForward.removeUpstream')} onClick={onRemove}>
            <Trash2 className="h-4 w-4 text-red-500" />
          </Button>
        )}
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label htmlFor={`${id}-type`}>{t('dnsForward.upstreamType')}</Label>
          <Select value={value.type} onValueChange={v => set({ type: v as DnsUpstreamType, upstream: "", upstreamPort: "", tlsName: "" })}>
            <SelectTrigger id={`${id}-type`}><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="dot">{t('dnsForward.types.dot')}</SelectItem>
              <SelectItem value="doh">{t('dnsForward.types.doh')}</SelectItem>
              <SelectItem value="udp">{t('dnsForward.types.udp')}</SelectItem>
              <SelectItem value="tcp">{t('dnsForward.types.tcp')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {(value.type === "dot" || isDoh) && (
          <div className="grid gap-2">
            <Label htmlFor={`${id}-preset`}>{t('dnsForward.preset')}</Label>
            <Select value="" onValueChange={applyPreset}>
              <SelectTrigger id={`${id}-preset`}><SelectValue placeholder={t('dnsForward.presetPlaceholder')} /></SelectTrigger>
              <SelectContent>
                {PRESETS.map(p => <SelectItem key={p.name} value={p.name}>{p.name}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
        )}
      </div>

      {isDoh ? (
        <div className="grid gap-2">
          <Label htmlFor={`${id}-url`}>{t('dnsForward.url')}</Label>
          <Input id={`${id}-url`} className="font-mono" value={value.upstream} onChange={e => set({ upstream: e.target.value })}
            placeholder="https://cloudflare-dns.com/dns-query" />
        </div>
      ) : (
        <div className="grid gap-2">
          <Label htmlFor={`${id}-server`}>{t('dnsForward.server')}</Label>
          <div className="grid grid-cols-[1fr_6rem] gap-2">
            <Input id={`${id}-server`} value={value.upstream} onChange={e => set({ upstream: e.target.value })}
              placeholder={value.type === "dot" ? "dns.google / 1.1.1.1" : "8.8.8.8"} />
            <Input aria-label={t('ports.forwardPort')} inputMode="numeric" value={value.upstreamPort}
              onChange={e => set({ upstreamPort: e.target.value })} placeholder={String(DEFAULT_PORT[value.type])} />
          </div>
        </div>
      )}

      {value.type === "dot" && (
        <div className="grid gap-2">
          <Label htmlFor={`${id}-tls`}>{t('dnsForward.tlsName')}</Label>
          <Input id={`${id}-tls`} value={value.tlsName} onChange={e => set({ tlsName: e.target.value })}
            placeholder={value.upstream.trim() || "cloudflare-dns.com"} />
          <p className="text-xs text-muted-foreground">{t('dnsForward.tlsNameHint')}</p>
        </div>
      )}
    </div>
  );
}

function DnsDialog({ forward, onClose }: { forward: DnsForward | null; onClose: () => void }) {
  const { t } = useTranslation();
  const save = useSaveDnsForward();
  const [draft, setDraft] = useState<DnsDraft>(forward ? toDraft(forward) : emptyDraft);
  const set = (patch: Partial<DnsDraft>) => setDraft(d => ({ ...d, ...patch }));
  const setUpstream = (i: number, u: UpstreamDraft) =>
    set({ upstreams: draft.upstreams.map((x, j) => (j === i ? u : x)) });

  const submit = () => {
    const listenPort = parsePort(draft.listenPort);
    if (Number.isNaN(listenPort)) return toast.warning(t('ports.invalidListenPort'));
    const upstreams: DnsUpstreamInput[] = [];
    for (const u of draft.upstreams) {
      const isDoh = u.type === "doh";
      const upstream = u.upstream.trim();
      if (!upstream) return toast.warning(isDoh ? t('dnsForward.needUrl') : t('dnsForward.needServer'));
      let upstreamPort: number | null = null;
      if (!isDoh && u.upstreamPort.trim() !== "") {
        upstreamPort = parsePort(u.upstreamPort);
        if (Number.isNaN(upstreamPort)) return toast.warning(t('ports.invalidForwardPort'));
      }
      upstreams.push({
        upstream_type: u.type,
        upstream,
        upstream_port: upstreamPort,
        tls_name: u.type === "dot" && u.tlsName.trim() ? u.tlsName.trim() : null,
      });
    }
    if (upstreams.length === 0) return toast.warning(t('dnsForward.needServer'));
    const input: DnsForwardInput = {
      listen_port: listenPort,
      listen_protocol: draft.listenProtocol,
      upstreams,
      balance: draft.balance,
      health_check_name: draft.checkName.trim() || DEFAULT_CHECK_NAME,
      health_check_secs: draft.checkSecs,
      access_list_id: draft.accessListId,
    };
    save.mutate(input, { onSuccess: onClose });
  };

  return (
    <Dialog open onOpenChange={o => { if (!o) onClose(); }}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{forward ? t('dnsForward.edit') : t('dnsForward.add')}</DialogTitle>
          <DialogDescription>{t('dnsForward.dialogDescription')}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="dns-listen">{t('ports.listenPort')}</Label>
              <Input id="dns-listen" inputMode="numeric" value={draft.listenPort} disabled={!!forward}
                onChange={e => set({ listenPort: e.target.value })} placeholder="53" />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="dns-listen-proto">{t('dnsForward.listenOn')}</Label>
              <Select value={draft.listenProtocol} onValueChange={v => set({ listenProtocol: v as DnsDraft["listenProtocol"] })}>
                <SelectTrigger id="dns-listen-proto"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="both">UDP + TCP</SelectItem>
                  <SelectItem value="udp">UDP</SelectItem>
                  <SelectItem value="tcp">TCP</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <p className="-mt-2 text-xs text-muted-foreground">{t('dnsForward.listenHint')}</p>

          <div className="grid gap-2">
            <div className="flex items-center justify-between gap-2">
              <Label>{t('dnsForward.upstreams')}</Label>
              {draft.upstreams.length < MAX_UPSTREAMS && (
                <Button type="button" variant="outline" size="sm"
                  onClick={() => set({ upstreams: [...draft.upstreams, blankUpstream()] })}>
                  <Plus className="mr-1 h-4 w-4" />{t('dnsForward.addUpstream')}
                </Button>
              )}
            </div>
            <p className="text-xs text-muted-foreground">{t('dnsForward.upstreamsHint')}</p>
            {draft.upstreams.map((u, i) => (
              <UpstreamEditor key={i} index={i} value={u} onChange={v => setUpstream(i, v)}
                onRemove={draft.upstreams.length > 1 ? () => set({ upstreams: draft.upstreams.filter((_, j) => j !== i) }) : null} />
            ))}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <BalanceField id="dns-balance" value={draft.balance} onChange={balance => set({ balance })} />
            <CheckIntervalField id="dns-check" value={draft.checkSecs} onChange={checkSecs => set({ checkSecs })} />
          </div>
          {draft.checkSecs > 0 && (
            <div className="grid gap-2">
              <Label htmlFor="dns-check-name">{t('dnsForward.checkName')}</Label>
              <Input id="dns-check-name" className="font-mono" value={draft.checkName}
                onChange={e => set({ checkName: e.target.value })} placeholder={DEFAULT_CHECK_NAME} />
              <p className="text-xs text-muted-foreground">{t('dnsForward.checkNameHint')}</p>
            </div>
          )}

          <AccessListField id="dns-acl" value={draft.accessListId} onChange={v => set({ accessListId: v })} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={submit} disabled={save.isPending}>
            {save.isPending && <RefreshCw className="mr-2 h-4 w-4 animate-spin" />}
            {t('common.save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
