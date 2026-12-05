import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, RefreshCw, ShieldCheck, ShieldOff, ShieldQuestion } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/hooks/useAuth";
import { useFirewall, useSyncFirewall } from "@/hooks/useForward";
import { cn } from "@/lib/utils";
import { firewallPortState, useAgo } from "./health";

const TONES = {
  good: "border-green-500/30 bg-green-500/5",
  warn: "border-amber-500/30 bg-amber-500/5",
  bad: "border-red-500/30 bg-red-500/5",
  muted: "bg-muted/40",
} as const;

/** How the forwards' ports are opened in the host firewall, above a forward list. */
export function FirewallNotice() {
  const { t } = useTranslation();
  const { canManageHosts } = useAuth();
  const { data: status } = useFirewall();
  const sync = useSyncFirewall();
  const ago = useAgo();
  if (!status) return null;

  const kinds = [...new Set(status.layers.map(l => l.kind))].join(", ");
  const allowed = [...new Set(status.layers.flatMap(l => l.ports))];
  let tone: keyof typeof TONES = "muted";
  let Icon = ShieldQuestion;
  let title: string;
  let detail: string | null = null;
  switch (status.state) {
    case "pending":
      Icon = Loader2;
      title = t('firewall.pending');
      break;
    case "ok":
      if (status.layers.length > 0) {
        tone = "good";
        Icon = ShieldCheck;
        title = t('firewall.managed', { kinds });
        detail = allowed.length > 0 ? t('firewall.allowed', { ports: allowed.join(", ") }) : t('firewall.noneYet');
      } else {
        Icon = ShieldCheck;
        title = t('firewall.nothingBlocks');
        detail = t('firewall.nothingBlocksHint');
      }
      break;
    case "unavailable":
      tone = "warn";
      Icon = AlertTriangle;
      title = t('firewall.unavailable');
      detail = status.message?.includes("Operation not permitted") ? t('firewall.noAccess') : status.message;
      break;
    case "error":
      tone = "bad";
      Icon = AlertTriangle;
      title = t('firewall.error');
      detail = status.message;
      break;
    case "off":
      Icon = ShieldOff;
      title = t('firewall.off');
      detail = t('firewall.offHint');
      break;
  }

  return (
    <div className={cn("mb-4 flex flex-col gap-3 rounded-md border p-3 text-sm sm:flex-row sm:items-start sm:justify-between", TONES[tone])}>
      <div className="flex min-w-0 gap-2">
        <Icon className={cn("mt-0.5 h-4 w-4 shrink-0", status.state === "pending" && "animate-spin")} />
        <div className="min-w-0 space-y-0.5">
          <div className="font-medium" title={status.layers.map(l => l.chain).join("\n") || undefined}>{title}</div>
          {detail && <div className="break-words text-xs text-muted-foreground">{detail}</div>}
          {status.layers.length > 0 && (
            <div className="text-xs text-muted-foreground">{t('firewall.cloudHint')}</div>
          )}
          {status.mode === "auto" && status.checked_at && (
            <div className="text-xs text-muted-foreground">{t('firewall.checked', { ago: ago(status.checked_at) })}</div>
          )}
        </div>
      </div>
      {canManageHosts && status.mode === "auto" && (
        <Button variant="outline" size="sm" className="shrink-0" onClick={() => sync.mutate()} disabled={sync.isPending}>
          <RefreshCw className={cn("mr-2 h-3.5 w-3.5", sync.isPending && "animate-spin")} />
          {t('firewall.checkNow')}
        </Button>
      )}
    </div>
  );
}

/** Whether a running listener's ports are allowed in the firewall; nothing
 *  when no firewall needs rules or they cannot be managed. */
export function FirewallMark({ ports }: { ports: string[] }) {
  const { t } = useTranslation();
  const { data: status } = useFirewall();
  const state = firewallPortState(status, ports);
  if (!state) return null;
  return state === "open" ? (
    <span className="flex items-center gap-1 text-xs text-green-700 dark:text-green-400">
      <ShieldCheck className="h-3 w-3" />{t('firewall.portOpen')}
    </span>
  ) : (
    <span className="flex items-center gap-1 text-xs text-amber-700 dark:text-amber-400">
      <AlertTriangle className="h-3 w-3" />{t('firewall.portNotOpen')}
    </span>
  );
}
