import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowRight, Lock, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { useHosts } from "@/hooks/useHosts";
import type { Host } from "@/hooks/useHosts";
import { useCertificates } from "@/hooks/useCertificates";
import { useDeleteRedirect, useSaveRedirect } from "@/hooks/useForward";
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
import { IssueCertDialog } from "@/components/hosts/IssueCertDialog";

const STATUSES = [301, 302, 303, 307, 308] as const;

export function Redirects() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: hosts, isLoading, isFetching, refetch } = useHosts();
  const { certs } = useCertificates();
  const saveRedirect = useSaveRedirect();
  const deleteRedirect = useDeleteRedirect();
  const [editing, setEditing] = useState<Host | null>(null);
  const [open, setOpen] = useState(false);
  const [certDomain, setCertDomain] = useState<string | null>(null);

  const redirects = useMemo(
    () => (hosts ?? []).filter(h => h.redirect_to).sort((a, b) => a.domain.localeCompare(b.domain)),
    [hosts],
  );

  const remove = (host: Host) => {
    // A host that also proxies somewhere keeps existing; only its redirect goes.
    if (host.target) {
      if (!confirm(t('redirects.removeConfirm', { domain: host.domain }))) return;
      saveRedirect.mutate({ ...host, redirect_to: null });
    } else {
      if (!confirm(t('redirects.deleteConfirm', { domain: host.domain }))) return;
      deleteRedirect.mutate(host.domain);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
          <div>
            <CardTitle>{t('redirects.title')}</CardTitle>
            <CardDescription>{t('redirects.description')}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="icon" onClick={() => refetch()} disabled={isFetching} aria-label={t('common.refresh')}>
              <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
            </Button>
            {canManageHosts && (
              <Button onClick={() => { setEditing(null); setOpen(true); }}>
                <Plus className="mr-2 h-4 w-4" />{t('redirects.add')}
              </Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('redirects.domain')}</TableHead>
              <TableHead>{t('redirects.to')}</TableHead>
              <TableHead>{t('redirects.code')}</TableHead>
              <TableHead>{t('redirects.keepPath')}</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {redirects.map(host => {
              const hasCert = certs.some(c => c.domain === host.domain);
              return (
                <TableRow key={host.domain}>
                  <TableCell className="font-medium">
                    <div className="flex items-center gap-2 break-all">
                      {host.domain}
                      {hasCert && <span title={t('redirects.httpsReady')}><ShieldCheck className="h-3 w-3 shrink-0 text-green-500" /></span>}
                    </div>
                  </TableCell>
                  <TableCell>
                    <span className="flex items-center gap-1 break-all font-mono text-sm">
                      <ArrowRight className="h-3 w-3 shrink-0 text-muted-foreground" />
                      {host.redirect_to}
                    </span>
                  </TableCell>
                  <TableCell><Badge variant="secondary">{host.redirect_status ?? 301}</Badge></TableCell>
                  <TableCell className="text-sm">{host.redirect_keep_path === false ? t('common.no') : t('common.yes')}</TableCell>
                  <TableCell className="text-right">
                    {canManageHosts && (
                      <div className="flex justify-end gap-1">
                        {!hasCert && (
                          <Button variant="ghost" size="icon" onClick={() => setCertDomain(host.domain)} title={t('redirects.issueCert')} aria-label={t('redirects.issueCert')}>
                            <Lock className="h-4 w-4" />
                          </Button>
                        )}
                        <Button variant="ghost" size="icon" onClick={() => { setEditing(host); setOpen(true); }} aria-label={t('common.edit')}>
                          <Pencil className="h-4 w-4" />
                        </Button>
                        <Button variant="ghost" size="icon" onClick={() => remove(host)} aria-label={t('common.delete')}>
                          <Trash2 className="h-4 w-4 text-red-500" />
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
            {!isLoading && redirects.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="h-24 text-center text-muted-foreground">{t('redirects.empty')}</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </CardContent>
      {open && (
        <RedirectDialog key={editing?.domain ?? "new"} host={editing} hosts={hosts ?? []} onClose={() => setOpen(false)} />
      )}
      <IssueCertDialog domain={certDomain} open={certDomain !== null} onOpenChange={o => { if (!o) setCertDomain(null); }} />
    </Card>
  );
}

function RedirectDialog({ host, hosts, onClose }: { host: Host | null; hosts: Host[]; onClose: () => void }) {
  const { t } = useTranslation();
  const save = useSaveRedirect();
  const [domain, setDomain] = useState(host?.domain ?? "");
  const [url, setUrl] = useState(host?.redirect_to ?? "https://");
  const [status, setStatus] = useState(String(host?.redirect_status ?? 301));
  const [keepPath, setKeepPath] = useState(host?.redirect_keep_path ?? true);

  const submit = () => {
    const name = domain.trim().toLowerCase();
    if (!name || /[\s/:]/.test(name)) return toast.warning(t('redirects.invalidDomain'));
    const target = url.trim();
    if (!/^https?:\/\/[^\s/]+/i.test(target)) return toast.warning(t('redirects.invalidUrl'));
    if (!host && hosts.some(h => h.domain === name)) return toast.warning(t('redirects.domainExists', { domain: name }));
    const fields = { redirect_to: target, redirect_status: Number(status), redirect_keep_path: keepPath };
    const payload: Partial<Host> = host
      ? { ...host, ...fields }
      : { domain: name, target: "", scheme: "http", ...fields };
    save.mutate(payload, { onSuccess: onClose });
  };

  return (
    <Dialog open onOpenChange={o => { if (!o) onClose(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{host ? t('redirects.edit') : t('redirects.add')}</DialogTitle>
          <DialogDescription>{t('redirects.dialogDescription')}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-2">
            <Label htmlFor="redirect-domain">{t('redirects.domain')}</Label>
            <Input id="redirect-domain" value={domain} disabled={!!host} onChange={e => setDomain(e.target.value)} placeholder="old.example.com" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="redirect-url">{t('redirects.to')}</Label>
            <Input id="redirect-url" className="font-mono" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://new.example.com" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="redirect-status">{t('redirects.code')}</Label>
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger id="redirect-status"><SelectValue /></SelectTrigger>
              <SelectContent>
                {STATUSES.map(code => (
                  <SelectItem key={code} value={String(code)}>{code} — {t(`redirects.codes.${code}`)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-start gap-2">
            <input
              id="redirect-keep-path"
              type="checkbox"
              className="mt-0.5 h-4 w-4 rounded border-gray-300"
              checked={keepPath}
              onChange={e => setKeepPath(e.target.checked)}
            />
            <div className="grid gap-1">
              <Label htmlFor="redirect-keep-path" className="cursor-pointer">{t('redirects.keepPath')}</Label>
              <p className="text-xs text-muted-foreground">{t('redirects.keepPathHint')}</p>
            </div>
          </div>
          {host?.target && <p className="text-xs text-muted-foreground">{t('redirects.proxyHostNote')}</p>}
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
