import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import { preflight, type PreflightCheck, type PreflightReport } from "@/hooks/useTools";
import { errorDetail } from "@/lib/api";
import { CheckRow, ErrorBox, ToneBadge } from "./common";
import { formatDate } from "./format";

export function Preflight() {
  const { t } = useTranslation();
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<PreflightReport | null>(null);
  const [error, setError] = useState("");

  const run = async () => {
    if (!domain.trim() || busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    try {
      setReport(await preflight(domain.trim()));
    } catch (e) {
      setError(errorDetail(e) || t('tools.failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('tools.preflight.title')}</CardTitle>
        <CardDescription>{t('tools.preflight.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end" onSubmit={e => { e.preventDefault(); run(); }}>
          <div className="grid gap-2">
            <Label htmlFor="preflight-domain">{t('tools.preflight.domain')}</Label>
            <Input id="preflight-domain" value={domain} onChange={e => setDomain(e.target.value)} placeholder="app.example.com, *.example.com" autoComplete="off" spellCheck={false} />
          </div>
          <Button type="submit" disabled={!domain.trim() || busy}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
            {t('tools.preflight.run')}
          </Button>
        </form>
        {busy && <p className="text-sm text-muted-foreground" aria-live="polite">{t('tools.preflight.running')}</p>}

        {error && <ErrorBox>{error}</ErrorBox>}
        {report && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <ToneBadge tone={report.ready ? "good" : "bad"}>{report.ready ? t('tools.preflight.ready') : t('tools.preflight.notReady')}</ToneBadge>
              <span className="break-all font-mono text-sm">{report.domain}</span>
            </div>
            <div className="rounded-md border px-3">
              {report.checks.map(c => <PreflightRow key={c.id} check={c} />)}
            </div>
            <p className="text-xs text-muted-foreground">{t('tools.preflight.note')}</p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function list(values: unknown): string {
  return Array.isArray(values) && values.length ? values.join(", ") : "—";
}

/** One check, explained in the user's language from its id, status and details. */
function PreflightRow({ check }: { check: PreflightCheck }) {
  const { t } = useTranslation();
  const d = check.detail;
  const title = t(`tools.preflight.checks.${check.id}`);
  switch (check.id) {
    case "name":
      return (
        <CheckRow status={check.status} title={title}>
          {check.status === "fail" && <p>{t(`tools.preflight.name.${d.reason}`)}</p>}
          {d.wildcard && <p>{d.dns_providers ? t('tools.preflight.name.wildcard') : t('tools.preflight.name.wildcardNoProvider')}</p>}
        </CheckRow>
      );
    case "dns":
      return (
        <CheckRow status={check.status} title={title}>
          {check.status === "fail" && (
            <p>{d.error ? t('tools.preflight.dns.error', { error: d.error }) : t('tools.preflight.dns.none', { rcode: d.rcode ?? "—" })}</p>
          )}
          <p>A: <span className="font-mono text-foreground">{list(d.ipv4)}</span></p>
          <p>AAAA: <span className="font-mono text-foreground">{list(d.ipv6)}</span></p>
          {Array.isArray(d.cname) && d.cname.length > 0 && <p>CNAME: <span className="font-mono">{list(d.cname)}</span></p>}
          <p className="text-xs">{t('tools.preflight.dns.resolver', { resolver: d.resolver })}</p>
        </CheckRow>
      );
    case "server_ip":
      return (
        <CheckRow status={check.status} title={title}>
          {d.ipv4 || d.ipv6 ? (
            <p>
              {d.ipv4 && <>IPv4: <span className="font-mono text-foreground">{d.ipv4}</span> </>}
              {d.ipv6 && <>IPv6: <span className="font-mono text-foreground">{d.ipv6}</span></>}
            </p>
          ) : <p>{t('tools.preflight.serverIp.unknown')}</p>}
        </CheckRow>
      );
    case "points_here":
      return (
        <CheckRow status={check.status} title={title}>
          {d.ipv4_match === false && <p>{t('tools.preflight.pointsHere.ipv4Elsewhere')}</p>}
          {d.ipv6_match === false && <p>{t('tools.preflight.pointsHere.ipv6Elsewhere')}</p>}
          {check.status === "pass" && <p>{t('tools.preflight.pointsHere.ok')}</p>}
          {check.status === "skip" && <p>{t('tools.preflight.pointsHere.unknown')}</p>}
        </CheckRow>
      );
    case "caa":
      return (
        <CheckRow status={check.status} title={title}>
          {d.error ? <p>{t('tools.preflight.caa.error', { error: d.error })}</p>
            : !d.found_at ? <p>{t('tools.preflight.caa.none')}</p>
            : (
              <>
                <p>{d.allows ? t('tools.preflight.caa.allows', { at: d.found_at }) : t('tools.preflight.caa.blocks', { at: d.found_at })}</p>
                {(d.records as string[]).map(r => <p key={r} className="break-all font-mono text-xs">{r}</p>)}
              </>
            )}
        </CheckRow>
      );
    case "http01":
      return (
        <CheckRow status={check.status} title={title}>
          {check.status === "skip" && <p>{t(`tools.preflight.http01.skip_${d.reason}`)}</p>}
          {check.status === "pass" && <p>{t('tools.preflight.http01.ok', { address: d.address ?? "—" })}</p>}
          {check.status === "fail" && (
            <>
              <p>
                {d.other_server
                  ? t('tools.preflight.http01.otherServer', { status: d.status })
                  : d.error_kind ? t('tools.preflight.http01.unreachable') : t('tools.preflight.http01.failed')}
              </p>
              {d.error && <p className="break-words text-xs">{d.error}</p>}
              <p className="text-xs">{t('tools.preflight.http01.hairpin')}</p>
            </>
          )}
          {d.final_url && d.redirects > 0 && <p className="break-all text-xs">{t('tools.preflight.http01.redirected', { url: d.final_url })}</p>}
        </CheckRow>
      );
    case "certificate":
      return (
        <CheckRow status={check.status} title={title}>
          {d.found ? (
            <p>
              {t('tools.preflight.certificate.found', { name: d.name, date: formatDate(d.not_after) })}
              {d.days_left < 0 && <> · {t('tools.cert.expired', { n: -d.days_left })}</>}
            </p>
          ) : <p>{t('tools.preflight.certificate.none')}</p>}
        </CheckRow>
      );
    case "host":
      return (
        <CheckRow status={check.status} title={title}>
          <p>{d.exists ? t('tools.preflight.host.exists') : t('tools.preflight.host.missing')}</p>
        </CheckRow>
      );
    default:
      return <CheckRow status={check.status} title={title} />;
  }
}
