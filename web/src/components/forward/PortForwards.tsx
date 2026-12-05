import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Activity, ArrowRight, Pencil, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { useAccessListName } from "@/hooks/useAccessLists";
import { useCheckStream, useDeleteStream, useSaveStream, useStreams } from "@/hooks/useForward";
import type { Balance, Stream, StreamInput, StreamStats, Target, TargetAddr } from "@/hooks/useForward";
import { formatBytes } from "@/lib/format";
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
import { useAgo } from "./health";
import { FirewallMark, FirewallNotice } from "./Firewall";

/** Destinations per list, as the server allows. */
const MAX_TARGETS = 16;

interface TargetDraft {
  host: string;
  port: string;
}

interface RouteDraft {
  pattern: string;
  targets: TargetDraft[];
}

interface StreamDraft {
  listenPort: string;
  protocol: Stream["protocol"];
  targets: TargetDraft[];
  accessListId: number | null;
  routes: RouteDraft[];
  balance: Balance;
  checkSecs: number;
}

const blankTarget = (port = ""): TargetDraft => ({ host: "", port });

const emptyDraft: StreamDraft = {
  listenPort: "",
  protocol: "tcp",
  targets: [blankTarget()],
  accessListId: null,
  routes: [],
  balance: "fastest",
  // New TCP streams are checked; see ports.checkHint for when to turn it off.
  checkSecs: 30,
};

const toTargetDrafts = (targets: Target[]): TargetDraft[] =>
  targets.map(t => ({ host: t.host, port: String(t.port) }));

function toDraft(s: Stream): StreamDraft {
  return {
    listenPort: String(s.listen_port),
    protocol: s.protocol,
    targets: s.targets.length > 0 ? toTargetDrafts(s.targets) : [blankTarget()],
    accessListId: s.access_list_id,
    routes: s.sni_routes.map(r => ({ pattern: r.pattern, targets: toTargetDrafts(r.targets) })),
    balance: s.balance,
    checkSecs: s.health_check_secs,
  };
}

/** The filled-in rows of a list; null when a row is half filled or a port is wrong. */
function parseTargets(rows: TargetDraft[]): TargetAddr[] | null {
  const out: TargetAddr[] = [];
  for (const row of rows) {
    const host = row.host.trim();
    if (!host && !row.port.trim()) continue;
    const port = parsePort(row.port);
    if (!host || Number.isNaN(port)) return null;
    out.push({ host, port });
  }
  return out;
}

function TargetList({ targets }: { targets: Target[] }) {
  return (
    <>
      {targets.map(t => (
        <HealthLine key={`${t.host}:${t.port}`} health={t.health}>{hostPort(t.host, t.port)}</HealthLine>
      ))}
    </>
  );
}

/** Connections and bytes of a running stream. */
function StatsLine({ stats, udp }: { stats: StreamStats; udp: boolean }) {
  const { t } = useTranslation();
  const ago = useAgo();
  return (
    <div className="flex flex-col gap-0.5 text-xs text-muted-foreground">
      <span>
        {t(udp ? 'ports.stats.sessions' : 'ports.stats.connections', { active: stats.active, total: stats.total })}
        {stats.failed > 0 && <span className="text-red-600 dark:text-red-400"> · {t('ports.stats.failed', { n: stats.failed })}</span>}
      </span>
      <span>↑ {formatBytes(stats.bytes_in)} · ↓ {formatBytes(stats.bytes_out)}</span>
      {udp
        ? <span>{t('ports.stats.lastReply', { when: ago(stats.last_reply) })}</span>
        : stats.last_at && <span>{t('ports.stats.lastConnection', { when: ago(stats.last_at) })}</span>}
    </div>
  );
}

export function PortForwards() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: streams, isLoading, isFetching, refetch } = useStreams();
  const deleteStream = useDeleteStream();
  const checkStream = useCheckStream();
  const accessListName = useAccessListName();
  const [editing, setEditing] = useState<Stream | null>(null);
  const [open, setOpen] = useState(false);

  const openNew = () => { setEditing(null); setOpen(true); };
  const openEdit = (s: Stream) => { setEditing(s); setOpen(true); };
  const remove = (s: Stream) => {
    if (!confirm(t('ports.deleteConfirm', { port: `${s.listen_port}/${s.protocol}` }))) return;
    deleteStream.mutate({ port: s.listen_port, protocol: s.protocol });
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
          <div>
            <CardTitle>{t('ports.title')}</CardTitle>
            <CardDescription>{t('ports.description')}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="icon" onClick={() => refetch()} disabled={isFetching} aria-label={t('common.refresh')}>
              <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
            </Button>
            {canManageHosts && (
              <Button onClick={openNew}><Plus className="mr-2 h-4 w-4" />{t('ports.add')}</Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <FirewallNotice />
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('ports.listen')}</TableHead>
              <TableHead>{t('ports.destination')}</TableHead>
              <TableHead>{t('forward.accessList')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {streams?.map(s => (
              <TableRow key={s.id}>
                <TableCell>
                  <div className="flex items-center gap-2">
                    <span className="font-mono">:{s.listen_port}</span>
                    <Badge variant="outline">{s.protocol.toUpperCase()}</Badge>
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex min-w-0 flex-col gap-1.5 font-mono text-sm">
                    {s.sni_routes.map(r => (
                      <div key={r.pattern} className="flex flex-wrap items-start gap-1">
                        <Badge variant="secondary" className="font-mono text-[11px]">SNI {r.pattern}</Badge>
                        <ArrowRight className="mt-1 h-3 w-3 shrink-0 text-muted-foreground" />
                        <div className="flex min-w-0 flex-col gap-0.5"><TargetList targets={r.targets} /></div>
                      </div>
                    ))}
                    {s.targets.length > 0 ? (
                      <div className="flex flex-wrap items-start gap-1">
                        {s.sni_routes.length > 0 && (
                          <Badge variant="outline" className="text-[11px]">{t('ports.otherwise')}</Badge>
                        )}
                        <div className="flex min-w-0 flex-col gap-0.5"><TargetList targets={s.targets} /></div>
                      </div>
                    ) : (
                      <span className="font-sans text-xs text-muted-foreground">{t('ports.unmatchedClosed')}</span>
                    )}
                    <BalanceSummary
                      balance={s.balance}
                      checkSecs={s.protocol === "tcp" ? s.health_check_secs : null}
                      many={s.targets.length > 1 || s.sni_routes.some(r => r.targets.length > 1)}
                    />
                  </div>
                </TableCell>
                <TableCell className="text-sm">{accessListName(s.access_list_id) ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell>
                  <div className="flex flex-col gap-1.5">
                    <ListenerBadge status={s.status} error={s.error} />
                    {s.status === "running" && <FirewallMark ports={[`${s.listen_port}/${s.protocol}`]} />}
                    {s.stats && <StatsLine stats={s.stats} udp={s.protocol === "udp"} />}
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  {canManageHosts && (
                    <div className="flex justify-end gap-1">
                      {s.protocol === "tcp" && s.status === "running" && (
                        <Button variant="ghost" size="icon" title={t('health.checkNow')} aria-label={t('health.checkNow')}
                          disabled={checkStream.isPending}
                          onClick={() => checkStream.mutate({ port: s.listen_port, protocol: s.protocol })}>
                          <Activity className={`h-4 w-4 ${checkStream.isPending && checkStream.variables?.port === s.listen_port ? 'animate-pulse' : ''}`} />
                        </Button>
                      )}
                      <Button variant="ghost" size="icon" onClick={() => openEdit(s)} aria-label={t('common.edit')}>
                        <Pencil className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="icon" onClick={() => remove(s)} aria-label={t('common.delete')}>
                        <Trash2 className="h-4 w-4 text-red-500" />
                      </Button>
                    </div>
                  )}
                </TableCell>
              </TableRow>
            ))}
            {!isLoading && (!streams || streams.length === 0) && (
              <TableRow>
                <TableCell colSpan={5} className="h-24 text-center text-muted-foreground">{t('ports.empty')}</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </CardContent>
      {open && (
        <StreamDialog
          key={editing ? `${editing.listen_port}/${editing.protocol}` : "new"}
          stream={editing}
          onClose={() => setOpen(false)}
        />
      )}
    </Card>
  );
}

/** Rows of host and port, with add and remove buttons. */
function TargetsEditor({ rows, onChange, single, portPlaceholder }: {
  rows: TargetDraft[];
  onChange: (rows: TargetDraft[]) => void;
  single: boolean;
  portPlaceholder: string;
}) {
  const { t } = useTranslation();
  const setRow = (i: number, patch: Partial<TargetDraft>) =>
    onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const shown = single ? rows.slice(0, 1) : rows;
  return (
    <div className="grid gap-2">
      {shown.map((r, i) => (
        <div key={i} className={`grid gap-2 ${single ? "grid-cols-[1fr_6rem]" : "grid-cols-[1fr_6rem_auto]"}`}>
          <Input aria-label={t('ports.forwardHost')} value={r.host} onChange={e => setRow(i, { host: e.target.value })}
            placeholder="10.0.0.5 / example.com" />
          <Input aria-label={t('ports.forwardPort')} inputMode="numeric" value={r.port}
            onChange={e => setRow(i, { port: e.target.value })} placeholder={portPlaceholder} />
          {!single && (
            <Button type="button" variant="ghost" size="icon" aria-label={t('ports.removeTarget')} disabled={rows.length === 1}
              onClick={() => onChange(rows.filter((_, j) => j !== i))}>
              <X className="h-4 w-4" />
            </Button>
          )}
        </div>
      ))}
      {!single && rows.length < MAX_TARGETS && (
        <Button type="button" variant="ghost" size="sm" className="w-fit"
          onClick={() => onChange([...rows, blankTarget(rows[rows.length - 1]?.port ?? "")])}>
          <Plus className="mr-1 h-4 w-4" />{t('ports.addTarget')}
        </Button>
      )}
    </div>
  );
}

function StreamDialog({ stream, onClose }: { stream: Stream | null; onClose: () => void }) {
  const { t } = useTranslation();
  const save = useSaveStream();
  const [draft, setDraft] = useState<StreamDraft>(stream ? toDraft(stream) : emptyDraft);
  const isTcp = draft.protocol === "tcp";
  const set = (patch: Partial<StreamDraft>) => setDraft(d => ({ ...d, ...patch }));
  const setRoute = (i: number, patch: Partial<RouteDraft>) =>
    set({ routes: draft.routes.map((r, j) => (j === i ? { ...r, ...patch } : r)) });

  const submit = () => {
    const listenPort = parsePort(draft.listenPort);
    if (Number.isNaN(listenPort)) return toast.warning(t('ports.invalidListenPort'));
    const targets = parseTargets(isTcp ? draft.targets : draft.targets.slice(0, 1));
    if (!targets) return toast.warning(t('ports.invalidTarget'));
    const routes = [];
    for (const r of isTcp ? draft.routes : []) {
      const routeTargets = parseTargets(r.targets);
      if (!r.pattern.trim() || !routeTargets || routeTargets.length === 0) {
        return toast.warning(t('ports.invalidRoute'));
      }
      routes.push({ pattern: r.pattern.trim(), targets: routeTargets });
    }
    if (targets.length === 0 && routes.length === 0) return toast.warning(isTcp ? t('ports.needTarget') : t('ports.needHost'));

    const input: StreamInput = {
      listen_port: listenPort,
      protocol: draft.protocol,
      targets,
      sni_routes: routes,
      balance: draft.balance,
      health_check_secs: isTcp ? draft.checkSecs : 0,
      access_list_id: draft.accessListId,
    };
    save.mutate(input, { onSuccess: onClose });
  };

  return (
    <Dialog open onOpenChange={o => { if (!o) onClose(); }}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{stream ? t('ports.edit') : t('ports.add')}</DialogTitle>
          <DialogDescription>{t('ports.dialogDescription')}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="stream-listen">{t('ports.listenPort')}</Label>
              <Input id="stream-listen" inputMode="numeric" value={draft.listenPort} disabled={!!stream}
                onChange={e => set({ listenPort: e.target.value })} placeholder="5353" />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="stream-protocol">{t('ports.protocol')}</Label>
              <Select value={draft.protocol} disabled={!!stream} onValueChange={v => set({ protocol: v as Stream["protocol"] })}>
                <SelectTrigger id="stream-protocol"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="tcp">TCP</SelectItem>
                  <SelectItem value="udp">UDP</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid gap-2">
            <Label>{isTcp ? t('ports.defaultTargets') : t('ports.target')}</Label>
            <TargetsEditor rows={draft.targets} onChange={targets => set({ targets })} single={!isTcp} portPlaceholder="443" />
            <p className="text-xs text-muted-foreground">{isTcp ? t('ports.defaultTargetHint') : t('ports.udpHint')}</p>
          </div>

          {isTcp && (
            <div className="grid gap-3 rounded-md border p-3">
              <div className="flex items-center justify-between gap-2">
                <Label>{t('ports.sniRoutes')}</Label>
                <Button type="button" variant="outline" size="sm"
                  onClick={() => set({ routes: [...draft.routes, { pattern: "", targets: [blankTarget("443")] }] })}>
                  <Plus className="mr-1 h-4 w-4" />{t('ports.addRoute')}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">{t('ports.sniHint')}</p>
              {draft.routes.map((r, i) => (
                <div key={i} className="grid gap-2 rounded-md bg-muted/40 p-2">
                  <div className="grid grid-cols-[1fr_auto] gap-2">
                    <Input aria-label={t('ports.sniPattern')} className="font-mono" value={r.pattern}
                      onChange={e => setRoute(i, { pattern: e.target.value })} placeholder="*.example.com" />
                    <Button type="button" variant="ghost" size="icon" aria-label={t('ports.removeRoute')}
                      onClick={() => set({ routes: draft.routes.filter((_, j) => j !== i) })}>
                      <Trash2 className="h-4 w-4 text-red-500" />
                    </Button>
                  </div>
                  <TargetsEditor rows={r.targets} onChange={targets => setRoute(i, { targets })} single={false} portPlaceholder="443" />
                </div>
              ))}
            </div>
          )}

          {isTcp && (
            <div className="grid gap-4 sm:grid-cols-2">
              <BalanceField id="stream-balance" value={draft.balance} onChange={balance => set({ balance })} />
              <CheckIntervalField id="stream-check" value={draft.checkSecs} onChange={checkSecs => set({ checkSecs })}
                hint={t('ports.checkHint')} />
            </div>
          )}

          <AccessListField id="stream-acl" value={draft.accessListId} onChange={v => set({ accessListId: v })} />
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
