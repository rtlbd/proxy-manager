import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import { useAccessLists } from "@/hooks/useAccessLists";
import type { Balance, Health, HealthState, ListenerState } from "@/hooks/useForward";
import { BALANCES, intervalText, useAgo } from "./health";

/** Running / error / stopped, with the error text underneath. */
export function ListenerBadge({ status, error, label }: { status: ListenerState; error?: string | null; label?: string }) {
  const { t } = useTranslation();
  const styles: Record<ListenerState, string> = {
    running: "bg-green-500/10 text-green-700 dark:text-green-400 border-green-500/20",
    error: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/20",
    stopped: "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/20",
  };
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <Badge variant="outline" className={`w-fit ${styles[status]}`}>
        {label ? `${label} · ` : ""}{t(`forward.status.${status}`)}
      </Badge>
      {error && <span className="break-words text-xs text-red-600 dark:text-red-400">{error}</span>}
    </div>
  );
}

/** Choose an access list (IP rules) or none. */
export function AccessListField({ value, onChange, id }: { value: number | null; onChange: (v: number | null) => void; id: string }) {
  const { t } = useTranslation();
  const { data: lists } = useAccessLists();
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{t('forward.accessList')}</Label>
      <Select value={value === null ? "none" : String(value)} onValueChange={v => onChange(v === "none" ? null : Number(v))}>
        <SelectTrigger id={id}><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="none">{t('forward.accessListNone')}</SelectItem>
          {lists?.map(list => (
            <SelectItem key={list.id} value={String(list.id)}>{list.name}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="text-xs text-muted-foreground">{t('forward.accessListHint')}</p>
    </div>
  );
}

const DOT_STYLES: Record<HealthState | "idle", string> = {
  up: "bg-green-500",
  down: "bg-red-500",
  unknown: "bg-zinc-400",
  idle: "bg-zinc-300 dark:bg-zinc-600",
};

/**
 * One destination with its health: a coloured dot, the address, the average
 * time and, when it is down, why. `health` is null while the forward is stopped.
 */
export function HealthLine({ health, children }: { health: Health | null; children: React.ReactNode }) {
  const { t } = useTranslation();
  const ago = useAgo();
  const state = health?.state ?? "idle";
  const details = health
    ? [
        t(`health.state.${health.state}`),
        health.since ? t('health.since', { when: ago(health.since) }) : null,
        health.last_check ? t('health.lastCheck', { when: ago(health.last_check) }) : null,
        health.last_ok ? t('health.lastOk', { when: ago(health.last_ok) }) : null,
        health.requests ? t('health.requests', { n: health.requests, failed: health.failures }) : null,
        health.last_error ? t('health.lastError', { error: health.last_error }) : null,
      ].filter(Boolean).join("\n")
    : t('health.notRunning');
  return (
    <div className="flex min-w-0 flex-col" title={details}>
      <span className="flex min-w-0 flex-wrap items-center gap-1.5">
        <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${DOT_STYLES[state]}`} aria-label={health ? t(`health.state.${health.state}`) : t('health.notRunning')} />
        <span className="min-w-0 break-all">{children}</span>
        {health?.latency_ms != null && (
          <span className="font-sans text-xs text-muted-foreground">{health.latency_ms < 10 ? health.latency_ms.toFixed(1) : Math.round(health.latency_ms)} ms</span>
        )}
      </span>
      {health?.last_error && health.state !== "unknown" && (
        <span className={`pl-3.5 font-sans text-xs ${health.state === "down" ? "text-red-600 dark:text-red-400" : "text-amber-600 dark:text-amber-400"}`}>
          {health.last_error}
        </span>
      )}
    </div>
  );
}

export function BalanceField({ value, onChange, id }: { value: Balance; onChange: (v: Balance) => void; id: string }) {
  const { t } = useTranslation();
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{t('health.balance')}</Label>
      <Select value={value} onValueChange={v => onChange(v as Balance)}>
        <SelectTrigger id={id}><SelectValue /></SelectTrigger>
        <SelectContent>
          {BALANCES.map(b => <SelectItem key={b} value={b}>{t(`health.balances.${b}`)}</SelectItem>)}
        </SelectContent>
      </Select>
      <p className="text-xs text-muted-foreground">{t(`health.balanceHints.${value}`)}</p>
    </div>
  );
}

const INTERVALS = [0, 10, 30, 60, 300];

/** Seconds between health checks; 0 turns them off. */
export function CheckIntervalField({ value, onChange, id, hint }: { value: number; onChange: (v: number) => void; id: string; hint?: string }) {
  const { t } = useTranslation();
  const options = INTERVALS.includes(value) ? INTERVALS : [...INTERVALS, value].sort((a, b) => a - b);
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{t('health.checkEvery')}</Label>
      <Select value={String(value)} onValueChange={v => onChange(Number(v))}>
        <SelectTrigger id={id}><SelectValue /></SelectTrigger>
        <SelectContent>
          {options.map(s => (
            <SelectItem key={s} value={String(s)}>{s === 0 ? t('health.checksOff') : intervalText(s, t)}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

/** "Fastest · checks every 10s" under a forward's destinations. */
export function BalanceSummary({ balance, checkSecs, many }: { balance: Balance; checkSecs: number | null; many: boolean }) {
  const { t } = useTranslation();
  const parts = [
    many ? t(`health.balances.${balance}`) : null,
    checkSecs === null ? null : checkSecs > 0 ? t('health.checks', { every: intervalText(checkSecs, t) }) : t('health.noChecks'),
  ].filter(Boolean);
  if (parts.length === 0) return null;
  return <span className="font-sans text-xs text-muted-foreground">{parts.join(" · ")}</span>;
}
