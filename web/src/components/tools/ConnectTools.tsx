import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowDown, Loader2, Play, Plus, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import {
  HTTP_METHODS, httpTest, isFailure, portCheck,
  type HttpHop, type HttpReport, type PortReport,
} from "@/hooks/useTools";
import { errorDetail } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { parsePort } from "@/lib/net";
import { CertDetails, ErrorBox, Field, PairTable, ToneBadge, Toggle } from "./common";
import { formatMs, statusTone, type Tone } from "./format";

const RESULT_TONES: Record<string, Tone> = {
  open: "good", refused: "bad", timeout: "warn", unreachable: "bad", error: "bad",
};

export function ConnectTools() {
  return (
    <div className="space-y-4">
      <PortCheck />
      <HttpTester />
    </div>
  );
}

function PortCheck() {
  const { t } = useTranslation();
  const [host, setHost] = useState("");
  const [port, setPort] = useState("");
  const [timeoutMs, setTimeoutMs] = useState("5000");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<PortReport | null>(null);
  const [error, setError] = useState("");

  const p = parsePort(port);
  const tm = Number(timeoutMs);
  const problem = !host.trim() || Number.isNaN(p)
    ? t('tools.port.needHostPort')
    : !Number.isInteger(tm) || tm < 500 || tm > 10000 ? t('tools.badTimeout', { max: 10000 }) : "";

  const run = async () => {
    if (problem || busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    try {
      const res = await portCheck({ host: host.trim(), port: p, timeout_ms: tm });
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
        <CardTitle>{t('tools.port.title')}</CardTitle>
        <CardDescription>{t('tools.port.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="grid gap-3 sm:grid-cols-[1fr_7rem_8rem_auto] sm:items-end" onSubmit={e => { e.preventDefault(); run(); }}>
          <div className="grid gap-2">
            <Label htmlFor="port-host">{t('tools.host')}</Label>
            <Input id="port-host" value={host} onChange={e => setHost(e.target.value)} placeholder="db.internal, 10.0.0.5, ::1" autoComplete="off" spellCheck={false} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="port-port">{t('tools.portNumber')}</Label>
            <Input id="port-port" value={port} onChange={e => setPort(e.target.value)} placeholder="5432" inputMode="numeric" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="port-timeout">{t('tools.timeout')}</Label>
            <Input id="port-timeout" value={timeoutMs} onChange={e => setTimeoutMs(e.target.value)} inputMode="numeric" />
          </div>
          <Button type="submit" disabled={!!problem || busy}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
            {t('tools.port.run')}
          </Button>
        </form>
        <p className="text-xs text-muted-foreground">{t('tools.port.hint')}</p>

        {error && <ErrorBox>{error}</ErrorBox>}
        {report && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <ToneBadge tone={report.open ? "good" : "bad"}>{report.open ? t('tools.port.open') : t('tools.port.closed')}</ToneBadge>
              <span className="font-mono text-sm">{report.host}:{report.port}</span>
              {report.resolve_ms !== null && <span className="text-xs text-muted-foreground">{t('tools.port.resolved', { time: formatMs(report.resolve_ms) })}</span>}
            </div>
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="px-3 py-2 font-medium">{t('tools.address')}</th>
                    <th className="px-3 py-2 font-medium">{t('tools.result')}</th>
                    <th className="px-3 py-2 text-right font-medium">{t('tools.time')}</th>
                  </tr>
                </thead>
                <tbody>
                  {report.attempts.map(a => (
                    <tr key={a.address} className="border-b align-top last:border-b-0">
                      <td className="px-3 py-2 font-mono text-xs">{a.address}</td>
                      <td className="px-3 py-2">
                        <ToneBadge tone={RESULT_TONES[a.result] ?? "bad"}>{t(`tools.port.results.${a.result}`)}</ToneBadge>
                        {a.error && a.result !== "open" && <div className="mt-1 break-words text-xs text-muted-foreground">{a.error}</div>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-right text-xs">{formatMs(a.elapsed_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface HeaderRow { name: string; value: string }

function HttpTester() {
  const { t } = useTranslation();
  const [method, setMethod] = useState<string>("GET");
  const [url, setUrl] = useState("");
  const [headers, setHeaders] = useState<HeaderRow[]>([]);
  const [body, setBody] = useState("");
  const [connectTo, setConnectTo] = useState("");
  const [follow, setFollow] = useState(true);
  const [verify, setVerify] = useState(true);
  const [timeoutMs, setTimeoutMs] = useState("10000");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<HttpReport | null>(null);
  const [error, setError] = useState("");

  const sendsBody = !["GET", "HEAD", "OPTIONS"].includes(method);
  const tm = Number(timeoutMs);
  const problem = !url.trim()
    ? t('tools.http.needUrl')
    : !Number.isInteger(tm) || tm < 500 || tm > 30000 ? t('tools.badTimeout', { max: 30000 }) : "";

  const updateHeader = (i: number, patch: Partial<HeaderRow>) =>
    setHeaders(list => list.map((h, j) => (j === i ? { ...h, ...patch } : h)));

  const run = async () => {
    if (problem || busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    try {
      const res = await httpTest({
        url: url.trim(),
        method,
        headers: headers.filter(h => h.name.trim() || h.value.trim()),
        body: sendsBody && body ? body : null,
        connect_to: connectTo.trim() || null,
        follow_redirects: follow,
        verify_tls: verify,
        timeout_ms: tm,
      });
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
        <CardTitle>{t('tools.http.title')}</CardTitle>
        <CardDescription>{t('tools.http.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="space-y-4" onSubmit={e => { e.preventDefault(); run(); }}>
          <div className="grid gap-2 sm:grid-cols-[8rem_1fr]">
            <Select value={method} onValueChange={setMethod}>
              <SelectTrigger aria-label={t('tools.http.method')}><SelectValue /></SelectTrigger>
              <SelectContent>
                {HTTP_METHODS.map(m => <SelectItem key={m} value={m}>{m}</SelectItem>)}
              </SelectContent>
            </Select>
            <Input value={url} onChange={e => setUrl(e.target.value)} placeholder="https://app.example.com/health" aria-label={t('tools.http.url')} autoComplete="off" spellCheck={false} />
          </div>

          <div className="grid gap-2">
            <div className="flex items-center justify-between gap-2">
              <Label>{t('tools.http.headers')}</Label>
              <Button type="button" variant="outline" size="sm" className="h-8" disabled={headers.length >= 30} onClick={() => setHeaders(h => [...h, { name: "", value: "" }])}>
                <Plus className="mr-1 h-3.5 w-3.5" />{t('tools.http.addHeader')}
              </Button>
            </div>
            {headers.map((h, i) => (
              <div key={i} className="grid gap-2 sm:grid-cols-[14rem_1fr_auto]">
                <Input value={h.name} onChange={e => updateHeader(i, { name: e.target.value })} placeholder="Authorization" aria-label={t('tools.http.headerName')} autoComplete="off" spellCheck={false} />
                <Input value={h.value} onChange={e => updateHeader(i, { value: e.target.value })} placeholder="Bearer …" aria-label={t('tools.http.headerValue')} autoComplete="off" spellCheck={false} />
                <Button type="button" variant="ghost" size="icon" onClick={() => setHeaders(list => list.filter((_, j) => j !== i))} aria-label={t('common.delete')}>
                  <Trash2 className="h-4 w-4 text-red-500" />
                </Button>
              </div>
            ))}
            <p className="text-xs text-muted-foreground">{t('tools.http.headersHint')}</p>
          </div>

          {sendsBody && (
            <div className="grid gap-2">
              <Label htmlFor="http-body">{t('tools.http.body')}</Label>
              <Textarea id="http-body" value={body} onChange={e => setBody(e.target.value)} className="font-mono text-xs" rows={4} placeholder='{"key": "value"}' />
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="http-connect">{t('tools.http.connectTo')}</Label>
              <Input id="http-connect" value={connectTo} onChange={e => setConnectTo(e.target.value)} placeholder="127.0.0.1:8080" autoComplete="off" spellCheck={false} />
              <p className="text-xs text-muted-foreground">{t('tools.http.connectToHint')}</p>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="http-timeout">{t('tools.timeout')}</Label>
              <Input id="http-timeout" value={timeoutMs} onChange={e => setTimeoutMs(e.target.value)} inputMode="numeric" />
            </div>
          </div>

          <div className="flex flex-wrap gap-6">
            <Toggle id="http-follow" checked={follow} onChange={setFollow} label={t('tools.http.follow')} />
            <Toggle id="http-verify" checked={verify} onChange={setVerify} label={t('tools.http.verify')} hint={t('tools.http.verifyHint')} />
          </div>

          <Button type="submit" disabled={!!problem || busy}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
            {t('tools.http.run')}
          </Button>
        </form>

        {error && <ErrorBox>{error}</ErrorBox>}
        {report && (
          <div className="space-y-2">
            {report.hops.map((hop, i) => (
              <div key={i} className="space-y-2">
                {i > 0 && <ArrowDown className="mx-auto h-4 w-4 text-muted-foreground" aria-hidden />}
                <HopDetails hop={hop} index={i} total={report.hops.length} />
              </div>
            ))}
            {report.too_many_redirects && <ErrorBox>{t('tools.http.tooManyRedirects', { n: report.hops.length - 1 })}</ErrorBox>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function HopDetails({ hop, index, total }: { hop: HttpHop; index: number; total: number }) {
  const { t } = useTranslation();
  const timing = hop.timing;
  const phases = [
    { key: "dns", ms: timing.dns_ms },
    { key: "connect", ms: timing.connect_ms },
    { key: "tls", ms: timing.tls_ms },
    { key: "wait", ms: timing.wait_ms },
    { key: "body", ms: timing.body_ms },
  ].filter(p => p.ms !== null) as { key: string; ms: number }[];
  return (
    <div className="space-y-3 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        {total > 1 && <Badge variant="secondary">{t('tools.http.hop', { n: index + 1 })}</Badge>}
        <Badge variant="outline" className="font-mono">{hop.method}</Badge>
        {hop.status !== null
          ? <ToneBadge tone={statusTone(hop.status)}>{hop.status} {hop.reason}</ToneBadge>
          : <ToneBadge tone="bad">{t(`tools.http.errors.${hop.error_kind ?? "error"}`)}</ToneBadge>}
        <span className="break-all font-mono text-sm">{hop.url}</span>
      </div>
      {hop.error && <ErrorBox>{hop.error}</ErrorBox>}
      <div className="grid gap-3 sm:grid-cols-4">
        <Field label={t('tools.address')} mono>{hop.address ?? "—"}</Field>
        <Field label={t('tools.http.version')}>{hop.version ?? "—"}</Field>
        <Field label={t('tools.http.total')}>{formatMs(timing.total_ms)}</Field>
        <Field label={t('tools.http.size')}>
          {hop.status === null ? "—" : `${formatBytes(hop.body_bytes)}${hop.body_truncated ? ` (${t('tools.http.truncated')})` : ""}`}
        </Field>
      </div>
      {phases.length > 0 && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {phases.map(p => <span key={p.key}>{t(`tools.http.phases.${p.key}`)}: <span className="text-foreground">{formatMs(p.ms)}</span></span>)}
        </div>
      )}
      {hop.redirect_to && (
        <div className="text-sm">{t('tools.http.redirectsTo')} <span className="break-all font-mono">{hop.redirect_to}</span></div>
      )}
      {hop.tls && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <ToneBadge tone={hop.tls.trusted ? "good" : "warn"}>{hop.tls.trusted ? t('tools.ssl.trusted') : t('tools.ssl.notTrusted')}</ToneBadge>
            <span className="text-xs text-muted-foreground">{hop.tls.protocol} · {hop.tls.cipher}</span>
            {hop.tls.verify_error && <span className="text-xs text-amber-700 dark:text-amber-400">{hop.tls.verify_error}</span>}
          </div>
          {hop.tls.certificate && (
            <details>
              <summary className="cursor-pointer text-sm text-muted-foreground">{t('tools.http.certificate')}</summary>
              <div className="mt-2"><CertDetails cert={hop.tls.certificate} /></div>
            </details>
          )}
        </div>
      )}
      {hop.headers.length > 0 && (
        <details>
          <summary className="cursor-pointer text-sm text-muted-foreground">{t('tools.http.responseHeaders', { n: hop.headers.length })}</summary>
          <div className="mt-2"><PairTable pairs={hop.headers} /></div>
        </details>
      )}
      {hop.body !== null && hop.body !== "" && (
        <details open={index === total - 1}>
          <summary className="cursor-pointer text-sm text-muted-foreground">{t('tools.http.responseBody')}</summary>
          <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-md bg-muted p-3 font-mono text-xs">{hop.body}</pre>
        </details>
      )}
      {hop.body_binary && <p className="text-xs text-muted-foreground">{t('tools.http.binary')}</p>}
    </div>
  );
}
