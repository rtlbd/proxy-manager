import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import { isFailure, tlsInspect, type TlsReport } from "@/hooks/useTools";
import { errorDetail } from "@/lib/api";
import { parsePort } from "@/lib/net";
import { CertDetails, ErrorBox, Field, ToneBadge } from "./common";
import { formatMs } from "./format";

export function SslInspector() {
  const { t } = useTranslation();
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [sni, setSni] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<TlsReport | null>(null);
  const [error, setError] = useState("");

  const p = parsePort(port);
  const problem = !host.trim() || Number.isNaN(p) ? t('tools.port.needHostPort') : "";

  const run = async () => {
    if (problem || busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    try {
      const res = await tlsInspect({ host: host.trim(), port: p, sni: sni.trim() || null, timeout_ms: 5000 });
      if (isFailure(res)) setError(res.error);
      else setReport(res);
    } catch (e) {
      setError(errorDetail(e) || t('tools.failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('tools.ssl.title')}</CardTitle>
        <CardDescription>{t('tools.ssl.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="grid gap-3 sm:grid-cols-[1fr_7rem_1fr_auto] sm:items-end" onSubmit={e => { e.preventDefault(); run(); }}>
          <div className="grid gap-2">
            <Label htmlFor="ssl-host">{t('tools.host')}</Label>
            <Input id="ssl-host" value={host} onChange={e => setHost(e.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="ssl-port">{t('tools.portNumber')}</Label>
            <Input id="ssl-port" value={port} onChange={e => setPort(e.target.value)} inputMode="numeric" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="ssl-sni">{t('tools.ssl.sni')}</Label>
            <Input id="ssl-sni" value={sni} onChange={e => setSni(e.target.value)} placeholder={t('tools.ssl.sniPlaceholder')} autoComplete="off" spellCheck={false} />
          </div>
          <Button type="submit" disabled={!!problem || busy}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
            {t('tools.ssl.run')}
          </Button>
        </form>
        <p className="text-xs text-muted-foreground">{t('tools.ssl.hint')}</p>

        {error && <ErrorBox>{error}</ErrorBox>}
        {report && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <ToneBadge tone={report.trusted ? "good" : "bad"}>{report.trusted ? t('tools.ssl.trusted') : t('tools.ssl.notTrusted')}</ToneBadge>
              <ToneBadge tone={report.name_matches ? "good" : "bad"}>
                {report.name_matches ? t('tools.ssl.nameMatches') : t('tools.ssl.nameMismatch')}
              </ToneBadge>
              {report.verify_error && <span className="text-sm text-red-700 dark:text-red-400">{report.verify_error}</span>}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label={t('tools.address')} mono>{report.address}</Field>
              <Field label={t('tools.ssl.sniSent')} mono>{report.sni ?? t('tools.ssl.noSni')}</Field>
              <Field label={t('tools.ssl.protocol')}>{report.protocol}</Field>
              <Field label={t('tools.ssl.cipher')} mono>{report.cipher}</Field>
              <Field label={t('tools.ssl.alpn')}>{report.alpn ?? "—"}</Field>
              <Field label={t('tools.ssl.timing')}>
                {formatMs(report.connect_ms)} + {formatMs(report.handshake_ms)}
              </Field>
            </div>
            <div className="space-y-2">
              <div className="text-sm font-medium">{t('tools.ssl.chain', { n: report.chain.length })}</div>
              {report.chain.map((cert, i) => (
                <CertDetails
                  key={`${cert.sha256}-${i}`}
                  cert={cert}
                  title={`${i === 0 ? t('tools.ssl.leaf') : t('tools.ssl.intermediate', { n: i })}: ${cert.common_name ?? cert.subject}`}
                />
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
