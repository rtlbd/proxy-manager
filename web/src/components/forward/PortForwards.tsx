import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowRight, Pencil, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { useAccessListName } from "@/hooks/useAccessLists";
import { useDeleteStream, useSaveStream, useStreams } from "@/hooks/useForward";
import type { Stream, StreamInput } from "@/hooks/useForward";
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

interface RouteDraft {
  pattern: string;
  host: string;
  port: string;
}

interface StreamDraft {
  listenPort: string;
  protocol: Stream["protocol"];
  host: string;
  port: string;
  accessListId: number | null;
  routes: RouteDraft[];
}

const emptyDraft: StreamDraft = {
  listenPort: "",
  protocol: "tcp",
  host: "",
  port: "",
  accessListId: null,
  routes: [],
};

function toDraft(s: Stream): StreamDraft {
  return {
    listenPort: String(s.listen_port),
    protocol: s.protocol,
    host: s.forward_host ?? "",
    port: s.forward_port === null ? "" : String(s.forward_port),
    accessListId: s.access_list_id,
    routes: s.sni_routes.map(r => ({ pattern: r.pattern, host: r.forward_host, port: String(r.forward_port) })),
  };
}

export function PortForwards() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: streams, isLoading, isFetching, refetch } = useStreams();
  const deleteStream = useDeleteStream();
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
                  <div className="flex min-w-0 flex-col gap-1 font-mono text-sm">
                    {s.sni_routes.map(r => (
                      <span key={r.pattern} className="flex flex-wrap items-center gap-1 break-all">
                        <Badge variant="secondary" className="font-mono text-[11px]">SNI {r.pattern}</Badge>
                        <ArrowRight className="h-3 w-3 shrink-0 text-muted-foreground" />
                        {hostPort(r.forward_host, r.forward_port)}
                      </span>
                    ))}
                    {s.forward_host ? (
                      <span className="flex flex-wrap items-center gap-1 break-all">
                        {s.sni_routes.length > 0 && (
                          <Badge variant="outline" className="text-[11px]">{t('ports.otherwise')}</Badge>
                        )}
                        {hostPort(s.forward_host, s.forward_port)}
                      </span>
                    ) : (
                      <span className="font-sans text-xs text-muted-foreground">{t('ports.unmatchedClosed')}</span>
                    )}
                  </div>
                </TableCell>
                <TableCell className="text-sm">{accessListName(s.access_list_id) ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell><ListenerBadge status={s.status} error={s.error} /></TableCell>
                <TableCell className="text-right">
                  {canManageHosts && (
                    <div className="flex justify-end gap-1">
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
    const host = draft.host.trim();
    const port = draft.port.trim() === "" ? null : parsePort(draft.port);
    if (host && (port === null || Number.isNaN(port))) return toast.warning(t('ports.invalidForwardPort'));
    const routes = isTcp ? draft.routes : [];
    for (const r of routes) {
      if (!r.pattern.trim() || !r.host.trim() || Number.isNaN(parsePort(r.port))) {
        return toast.warning(t('ports.invalidRoute'));
      }
    }
    if (!host && routes.length === 0) return toast.warning(isTcp ? t('ports.needTarget') : t('ports.needHost'));

    const input: StreamInput = {
      listen_port: listenPort,
      protocol: draft.protocol,
      forward_host: host || null,
      forward_port: host ? port : null,
      access_list_id: draft.accessListId,
      sni_routes: routes.map(r => ({ pattern: r.pattern.trim(), forward_host: r.host.trim(), forward_port: parsePort(r.port) })),
    };
    save.mutate(input, { onSuccess: onClose });
  };

  return (
    <Dialog open onOpenChange={o => { if (!o) onClose(); }}>
      <DialogContent className="max-w-2xl">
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
            <Label>{isTcp ? t('ports.defaultTarget') : t('ports.target')}</Label>
            <div className="grid grid-cols-[1fr_7rem] gap-2">
              <Input aria-label={t('ports.forwardHost')} value={draft.host} onChange={e => set({ host: e.target.value })} placeholder="10.0.0.5 / example.com" />
              <Input aria-label={t('ports.forwardPort')} inputMode="numeric" value={draft.port} onChange={e => set({ port: e.target.value })} placeholder="443" />
            </div>
            {isTcp && <p className="text-xs text-muted-foreground">{t('ports.defaultTargetHint')}</p>}
          </div>

          {isTcp && (
            <div className="grid gap-2 rounded-md border p-3">
              <div className="flex items-center justify-between gap-2">
                <Label>{t('ports.sniRoutes')}</Label>
                <Button type="button" variant="outline" size="sm"
                  onClick={() => set({ routes: [...draft.routes, { pattern: "", host: "", port: "443" }] })}>
                  <Plus className="mr-1 h-4 w-4" />{t('ports.addRoute')}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">{t('ports.sniHint')}</p>
              {draft.routes.map((r, i) => (
                <div key={i} className="grid grid-cols-[1fr_auto] gap-2 sm:grid-cols-[1fr_1fr_6rem_auto]">
                  <Input aria-label={t('ports.sniPattern')} className="font-mono max-sm:col-span-2" value={r.pattern}
                    onChange={e => setRoute(i, { pattern: e.target.value })} placeholder="*.example.com" />
                  <Input aria-label={t('ports.forwardHost')} value={r.host} onChange={e => setRoute(i, { host: e.target.value })} placeholder="10.0.0.6" />
                  <Input aria-label={t('ports.forwardPort')} inputMode="numeric" value={r.port} onChange={e => setRoute(i, { port: e.target.value })} placeholder="443" className="max-sm:col-start-1" />
                  <Button type="button" variant="ghost" size="icon" aria-label={t('ports.removeRoute')}
                    className="max-sm:col-start-2 max-sm:row-start-2"
                    onClick={() => set({ routes: draft.routes.filter((_, j) => j !== i) })}>
                    <X className="h-4 w-4" />
                  </Button>
                </div>
              ))}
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
