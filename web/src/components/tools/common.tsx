import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, CircleDashed, Info, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import type { CertInfo, CheckStatus } from "@/hooks/useTools";
import { cn } from "@/lib/utils";
import { formatDate, type Tone } from "./format";

const TONES: Record<Tone, string> = {
  good: "bg-green-500/10 text-green-700 dark:text-green-400 border-green-500/20",
  bad: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/20",
  warn: "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/20",
  info: "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/20",
  muted: "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/20",
};

export function ToneBadge({ tone, children, className }: { tone: Tone; children: React.ReactNode; className?: string }) {
  return <Badge variant="outline" className={cn("w-fit whitespace-nowrap", TONES[tone], className)}>{children}</Badge>;
}

const CHECK_ICONS: Record<CheckStatus, { icon: typeof CheckCircle2; className: string }> = {
  pass: { icon: CheckCircle2, className: "text-green-600 dark:text-green-400" },
  warn: { icon: AlertTriangle, className: "text-amber-600 dark:text-amber-400" },
  fail: { icon: XCircle, className: "text-red-600 dark:text-red-400" },
  info: { icon: Info, className: "text-blue-600 dark:text-blue-400" },
  skip: { icon: CircleDashed, className: "text-muted-foreground" },
};

/** One line of a checklist: an icon for the status, a title and details. */
export function CheckRow({ status, title, children }: { status: CheckStatus; title: string; children?: React.ReactNode }) {
  const { t } = useTranslation();
  const { icon: Icon, className } = CHECK_ICONS[status];
  return (
    <div className="flex gap-3 border-b py-3 last:border-b-0">
      <Icon className={cn("mt-0.5 h-5 w-5 shrink-0", className)} aria-label={t(`tools.status.${status}`)} />
      <div className="min-w-0 flex-1 space-y-1">
        <div className="font-medium">{title}</div>
        {children && <div className="space-y-1 text-sm text-muted-foreground">{children}</div>}
      </div>
    </div>
  );
}

/** A label and a value, for result summaries. */
export function Field({ label, children, mono }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={cn("break-all text-sm", mono && "font-mono")}>{children}</div>
    </div>
  );
}

/** An error the tool ran into, shown where the result would be. */
export function ErrorBox({ children }: { children: React.ReactNode }) {
  return (
    <div role="alert" className="break-words rounded-md border border-red-500/30 bg-red-500/5 p-3 text-sm text-red-700 dark:text-red-400">
      {children}
    </div>
  );
}

/** A checkbox with its label. */
export function Toggle({ id, checked, onChange, label, hint }: {
  id: string; checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string;
}) {
  return (
    <div className="flex items-start gap-2">
      <input
        type="checkbox"
        id={id}
        className="mt-0.5 h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
        checked={checked}
        onChange={e => onChange(e.target.checked)}
      />
      <div className="grid gap-0.5">
        <Label htmlFor={id} className="cursor-pointer text-sm font-medium leading-none">{label}</Label>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
    </div>
  );
}

/** Days until a certificate expires, coloured by how soon. */
export function DaysLeft({ days }: { days: number | null | undefined }) {
  const { t } = useTranslation();
  if (days === null || days === undefined) return null;
  if (days < 0) return <ToneBadge tone="bad">{t('tools.cert.expired', { n: -days })}</ToneBadge>;
  return <ToneBadge tone={days < 14 ? "warn" : "good"}>{t('tools.cert.daysLeft', { n: days })}</ToneBadge>;
}

/** The details of one certificate. */
export function CertDetails({ cert, title }: { cert: CertInfo; title?: string }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-3 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="break-all font-medium">{title ?? cert.common_name ?? cert.subject}</span>
        <DaysLeft days={cert.days_left} />
        {cert.self_signed && <ToneBadge tone="warn">{t('tools.cert.selfSigned')}</ToneBadge>}
        {cert.is_ca && <ToneBadge tone="muted">{t('tools.cert.ca')}</ToneBadge>}
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t('tools.cert.subject')}>{cert.subject || "—"}</Field>
        <Field label={t('tools.cert.issuer')}>{cert.issuer || "—"}</Field>
        <Field label={t('tools.cert.validFrom')}>{formatDate(cert.not_before)}</Field>
        <Field label={t('tools.cert.validUntil')}>{formatDate(cert.not_after)}</Field>
        <Field label={t('tools.cert.key')}>{cert.key}</Field>
        <Field label={t('tools.cert.signature')}>{cert.signature_algorithm}</Field>
        <Field label={t('tools.cert.serial')} mono>{cert.serial}</Field>
        <Field label={t('tools.cert.sha256')} mono>{cert.sha256}</Field>
      </div>
      {cert.sans.length > 0 && (
        <div>
          <div className="text-xs text-muted-foreground">{t('tools.cert.sans', { n: cert.sans.length })}</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {cert.sans.map(s => <Badge key={s} variant="secondary" className="break-all font-mono font-normal">{s}</Badge>)}
          </div>
        </div>
      )}
    </div>
  );
}

/** Name/value pairs such as HTTP headers. */
export function PairTable({ pairs }: { pairs: [string, string][] }) {
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-sm">
        <tbody>
          {pairs.map(([name, value], i) => (
            <tr key={`${name}-${i}`} className="border-b last:border-b-0 align-top">
              <td className="w-px whitespace-nowrap px-3 py-1.5 font-mono text-xs text-muted-foreground">{name}</td>
              <td className="break-all px-3 py-1.5 font-mono text-xs">{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
