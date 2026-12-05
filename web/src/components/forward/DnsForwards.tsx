import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { useAccessListName } from "@/hooks/useAccessLists";
import { useDeleteDnsForward, useDnsForwards, useSaveDnsForward } from "@/hooks/useForward";
import type { DnsForward, DnsForwardInput, DnsUpstreamType } from "@/hooks/useForward";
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
import { AccessListField, ListenerBadge } from "./shared";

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

interface DnsDraft {
  listenPort: string;
  listenProtocol: DnsForward["listen_protocol"];
  type: DnsUpstreamType;
  upstream: string;
  upstreamPort: string;
  tlsName: string;
  accessListId: number | null;
}

const emptyDraft: DnsDraft = {
  listenPort: "53",
  listenProtocol: "both",
  type: "dot",
  upstream: "",
  upstreamPort: "",
  tlsName: "",
  accessListId: null,
};

function toDraft(f: DnsForward): DnsDraft {
  return {
    listenPort: String(f.listen_port),
    listenProtocol: f.listen_protocol,
    type: f.upstream_type,
    upstream: f.upstream,
    upstreamPort: f.upstream_port === null || f.upstream_port === DEFAULT_PORT[f.upstream_type] ? "" : String(f.upstream_port),
    tlsName: f.tls_name && f.tls_name !== f.upstream ? f.tls_name : "",
    accessListId: f.access_list_id,
  };
}

function upstreamLabel(f: DnsForward) {
  if (f.upstream_type === "doh") return f.upstream;
  const addr = hostPort(f.upstream, f.upstream_port);
  return f.upstream_type === "dot" && f.tls_name && f.tls_name !== f.upstream ? `${addr} (${f.tls_name})` : addr;
}

export function DnsForwards() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: forwards, isLoading, isFetching, refetch } = useDnsForwards();
  const deleteForward = useDeleteDnsForward();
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
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <Badge variant="secondary">{TYPE_LABELS[f.upstream_type]}</Badge>
                    <span className="break-all font-mono text-sm">{upstreamLabel(f)}</span>
                  </div>
                </TableCell>
                <TableCell className="text-sm">{accessListName(f.access_list_id) ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell>
                  <div className="flex flex-col gap-1">
                    {f.listeners.map(l => (
                      <ListenerBadge key={l.protocol} status={l.status} error={l.error} label={l.protocol.toUpperCase()} />
                    ))}
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  {canManageHosts && (
                    <div className="flex justify-end gap-1">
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

function DnsDialog({ forward, onClose }: { forward: DnsForward | null; onClose: () => void }) {
  const { t } = useTranslation();
  const save = useSaveDnsForward();
  const [draft, setDraft] = useState<DnsDraft>(forward ? toDraft(forward) : emptyDraft);
  const set = (patch: Partial<DnsDraft>) => setDraft(d => ({ ...d, ...patch }));
  const isDoh = draft.type === "doh";

  const applyPreset = (name: string) => {
    const preset = PRESETS.find(p => p.name === name);
    if (!preset) return;
    if (isDoh) set({ upstream: preset.doh, upstreamPort: "", tlsName: "" });
    else set({ type: "dot", upstream: preset.dot.host, upstreamPort: "", tlsName: preset.dot.tlsName });
  };

  const submit = () => {
    const listenPort = parsePort(draft.listenPort);
    if (Number.isNaN(listenPort)) return toast.warning(t('ports.invalidListenPort'));
    const upstream = draft.upstream.trim();
    if (!upstream) return toast.warning(isDoh ? t('dnsForward.needUrl') : t('dnsForward.needServer'));
    let upstreamPort: number | null = null;
    if (!isDoh && draft.upstreamPort.trim() !== "") {
      upstreamPort = parsePort(draft.upstreamPort);
      if (Number.isNaN(upstreamPort)) return toast.warning(t('ports.invalidForwardPort'));
    }
    const input: DnsForwardInput = {
      listen_port: listenPort,
      listen_protocol: draft.listenProtocol,
      upstream_type: draft.type,
      upstream,
      upstream_port: upstreamPort,
      tls_name: draft.type === "dot" && draft.tlsName.trim() ? draft.tlsName.trim() : null,
      access_list_id: draft.accessListId,
    };
    save.mutate(input, { onSuccess: onClose });
  };

  return (
    <Dialog open onOpenChange={o => { if (!o) onClose(); }}>
      <DialogContent className="max-w-2xl">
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

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="dns-type">{t('dnsForward.upstreamType')}</Label>
              <Select value={draft.type} onValueChange={v => set({ type: v as DnsUpstreamType, upstream: "", upstreamPort: "", tlsName: "" })}>
                <SelectTrigger id="dns-type"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="dot">{t('dnsForward.types.dot')}</SelectItem>
                  <SelectItem value="doh">{t('dnsForward.types.doh')}</SelectItem>
                  <SelectItem value="udp">{t('dnsForward.types.udp')}</SelectItem>
                  <SelectItem value="tcp">{t('dnsForward.types.tcp')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {(draft.type === "dot" || isDoh) && (
              <div className="grid gap-2">
                <Label htmlFor="dns-preset">{t('dnsForward.preset')}</Label>
                <Select value="" onValueChange={applyPreset}>
                  <SelectTrigger id="dns-preset"><SelectValue placeholder={t('dnsForward.presetPlaceholder')} /></SelectTrigger>
                  <SelectContent>
                    {PRESETS.map(p => <SelectItem key={p.name} value={p.name}>{p.name}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>

          {isDoh ? (
            <div className="grid gap-2">
              <Label htmlFor="dns-url">{t('dnsForward.url')}</Label>
              <Input id="dns-url" className="font-mono" value={draft.upstream} onChange={e => set({ upstream: e.target.value })}
                placeholder="https://cloudflare-dns.com/dns-query" />
            </div>
          ) : (
            <div className="grid gap-2">
              <Label>{t('dnsForward.server')}</Label>
              <div className="grid grid-cols-[1fr_7rem] gap-2">
                <Input aria-label={t('dnsForward.server')} value={draft.upstream} onChange={e => set({ upstream: e.target.value })}
                  placeholder={draft.type === "dot" ? "dns.google / 1.1.1.1" : "8.8.8.8"} />
                <Input aria-label={t('ports.forwardPort')} inputMode="numeric" value={draft.upstreamPort}
                  onChange={e => set({ upstreamPort: e.target.value })} placeholder={String(DEFAULT_PORT[draft.type])} />
              </div>
            </div>
          )}

          {draft.type === "dot" && (
            <div className="grid gap-2">
              <Label htmlFor="dns-tls-name">{t('dnsForward.tlsName')}</Label>
              <Input id="dns-tls-name" value={draft.tlsName} onChange={e => set({ tlsName: e.target.value })}
                placeholder={draft.upstream.trim() || "cloudflare-dns.com"} />
              <p className="text-xs text-muted-foreground">{t('dnsForward.tlsNameHint')}</p>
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
