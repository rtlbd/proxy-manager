import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import { useAccessLists } from "@/hooks/useAccessLists";
import type { ListenerState } from "@/hooks/useForward";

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
