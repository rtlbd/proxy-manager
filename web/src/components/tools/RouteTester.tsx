import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import { routeTest, type CheckStatus, type RouteReport } from "@/hooks/useTools";
import { errorDetail } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { CheckRow, ErrorBox, Field, PairTable, ToneBadge } from "./common";
import { formatDate, type Tone } from "./format";

const OUTCOME_TONES: Record<RouteReport["outcome"]["kind"], Tone> = {
  proxy: "good",
  acme: "info",
  force_https: "info",
  redirect: "info",
  auth: "warn",
  forbidden: "bad",
  blocked: "bad",
  not_found: "bad",
  no_targets: "bad",
};

export function RouteTester() {
  const { t } = useTranslation();
  const [url, setUrl] = useState("");
  const [clientIp, setClientIp] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<RouteReport | null>(null);
  const [error, setError] = useState("");

  const run = async () => {
    if (!url.trim() || busy) return;
    setBusy(true);
    setError("");
    setReport(null);
    try {
      setReport(await routeTest({ url: url.trim(), client_ip: clientIp.trim() || null }));
    } catch (e) {
      setError(errorDetail(e) || t('tools.failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('tools.route.title')}</CardTitle>
        <CardDescription>{t('tools.route.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="grid gap-3 sm:grid-cols-[1fr_14rem_auto] sm:items-end" onSubmit={e => { e.preventDefault(); run(); }}>
          <div className="grid gap-2">
            <Label htmlFor="route-url">{t('tools.route.url')}</Label>
            <Input id="route-url" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://app.example.com/api/users?page=2" autoComplete="off" spellCheck={false} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="route-ip">{t('tools.route.clientIp')}</Label>
            <Input id="route-ip" value={clientIp} onChange={e => setClientIp(e.target.value)} placeholder={t('tools.route.clientIpPlaceholder')} autoComplete="off" spellCheck={false} />
          </div>
          <Button type="submit" disabled={!url.trim() || busy}>
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
            {t('tools.route.run')}
          </Button>
        </form>
        <p className="text-xs text-muted-foreground">{t('tools.route.hint')}</p>

        {error && <ErrorBox>{error}</ErrorBox>}
        {report && <RouteResult report={report} />}
      </CardContent>
    </Card>
  );
}

function RouteResult({ report: r }: { report: RouteReport }) {
  const { t } = useTranslation();
  const o = r.outcome;
  const steps: { status: CheckStatus; title: string; body?: React.ReactNode }[] = [];

  steps.push({
    status: r.blocked ? "fail" : r.client_ip ? "pass" : "skip",
    title: t('tools.route.steps.blockList'),
    body: r.blocked ? t('tools.route.blocked', { ip: r.client_ip }) : r.client_ip ? t('tools.route.notBlocked', { ip: r.client_ip }) : t('tools.route.noClientIp'),
  });
  if (r.acme && !r.blocked) {
    steps.push({ status: "info", title: t('tools.route.steps.acme'), body: t('tools.route.acme') });
  }
  if (!r.blocked && !r.acme) {
    steps.push({
      status: r.host_found ? "pass" : "fail",
      title: t('tools.route.steps.host'),
      body: r.host_found
        ? t('tools.route.hostFound', { host: r.host })
        : (
          <>
            <p>{t('tools.route.hostMissing', { host: r.host })}</p>
            {r.suggestions.length > 0 && <p>{t('tools.route.suggestions', { hosts: r.suggestions.join(", ") })}</p>}
          </>
        ),
    });
  }
  if (r.force_https) {
    steps.push({ status: "info", title: t('tools.route.steps.forceHttps'), body: <span className="break-all">{t('tools.route.forceHttps', { url: r.force_https })}</span> });
  }
  if (r.redirect) {
    steps.push({
      status: "info",
      title: t('tools.route.steps.redirect'),
      body: <span className="break-all">{t('tools.route.redirect', { status: r.redirect.status, url: r.redirect.location })}</span>,
    });
  }
  if (r.access) {
    const a = r.access;
    const status: CheckStatus = a.name === null ? "warn" : a.ip_result === "denied" ? "fail" : a.basic_auth_users > 0 ? "warn" : "pass";
    steps.push({
      status,
      title: t('tools.route.steps.access', { name: a.name ?? `#${a.id}` }),
      body: (
        <>
          {a.name === null && <p>{t('tools.route.accessMissing')}</p>}
          {a.ip_result === "no_rules" && <p>{t('tools.route.noIpRules')}</p>}
          {a.ip_result !== "no_rules" && (
            <p>
              {a.ip_result === "allowed" ? t('tools.route.ipAllowed') : t('tools.route.ipDenied')}{" "}
              {a.matched_rule
                ? t('tools.route.matchedRule', { ip: a.matched_rule[0], action: t(`tools.route.actions.${a.matched_rule[1]}`, { defaultValue: a.matched_rule[1] }) })
                : t('tools.route.noRuleMatched', { n: a.ip_rules })}
            </p>
          )}
          {a.client_ip_unknown && <p>{t('tools.route.clientIpUnknown')}</p>}
          {a.basic_auth_users > 0 && a.ip_result !== "denied" && <p>{t('tools.route.basicAuth', { count: a.basic_auth_users })}</p>}
        </>
      ),
    });
  }
  if (r.upstream) {
    const u = r.upstream;
    steps.push({
      status: u.targets.length ? "pass" : "fail",
      title: r.location ? t('tools.route.steps.location', { path: r.location }) : t('tools.route.steps.upstream'),
      body: (
        <div className="space-y-2">
          {u.targets.length === 0 && <p>{t('tools.route.noTargets')}</p>}
          {u.targets.map(tg => (
            <p key={tg.target} className="break-all font-mono text-xs text-foreground">→ {tg.url}</p>
          ))}
          {u.targets.length > 1 && <p className="text-xs">{t('tools.route.balanced')}</p>}
          {u.rewritten && <p className="text-xs">{t('tools.route.rewritten', { path: u.path })}</p>}
          <div className="grid gap-2 pt-1 sm:grid-cols-4">
            <Field label={t('tools.route.connectTimeout')}>{u.connect_timeout_ms} ms</Field>
            <Field label={t('tools.route.readTimeout')}>{u.read_timeout_ms !== null ? `${u.read_timeout_ms} ms` : "—"}</Field>
            <Field label={t('tools.route.writeTimeout')}>{u.write_timeout_ms !== null ? `${u.write_timeout_ms} ms` : "—"}</Field>
            <Field label={t('tools.route.maxBody')}>{u.max_body_bytes !== null ? formatBytes(u.max_body_bytes) : t('tools.route.unlimited')}</Field>
          </div>
          {u.scheme === "https" && (
            <p className="text-xs">
              {u.verify_tls ? t('tools.route.verifyOn') : t('tools.route.verifyOff')}
              {u.sni && <> · {t('tools.route.sni', { sni: u.sni })}</>}
            </p>
          )}
          {u.request_headers.length > 0 && (
            <div className="space-y-1">
              <div className="text-xs">{t('tools.route.requestHeaders')}</div>
              <PairTable pairs={u.request_headers} />
            </div>
          )}
          {u.response_headers.length > 0 && (
            <div className="space-y-1">
              <div className="text-xs">{t('tools.route.responseHeaders')}</div>
              <PairTable pairs={u.response_headers} />
            </div>
          )}
        </div>
      ),
    });
  }
  if (r.certificate) {
    const c = r.certificate;
    steps.push({
      status: c.name === "default" || !c.covers_host || (c.days_left ?? 0) < 0 ? "warn" : "pass",
      title: t('tools.route.steps.certificate'),
      body: (
        <>
          <p>
            {c.name === "default" ? t('tools.route.defaultCert') : t('tools.route.certFile', { name: c.name })}
            {c.not_after && <> · {t('tools.route.certUntil', { date: formatDate(c.not_after) })}</>}
          </p>
          {!c.covers_host && <p>{t('tools.route.certNotCovering', { host: r.host })}</p>}
          {(c.days_left ?? 0) < 0 && <p>{t('tools.cert.expired', { n: -(c.days_left ?? 0) })}</p>}
        </>
      ),
    });
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <ToneBadge tone={OUTCOME_TONES[o.kind]}>{o.status ? `${o.status} · ` : ""}{t(`tools.route.outcomes.${o.kind}`)}</ToneBadge>
        {o.location && <span className="break-all font-mono text-sm">→ {o.location}</span>}
      </div>
      <div className="rounded-md border px-3">
        {steps.map((s, i) => (
          <CheckRow key={i} status={s.status} title={s.title}>{s.body}</CheckRow>
        ))}
      </div>
    </div>
  );
}
