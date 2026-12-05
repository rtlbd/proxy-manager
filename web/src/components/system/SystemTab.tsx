import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import {
  Clock, Cpu, Database, HardDrive, Loader2, MemoryStick, Network, Server, Settings2,
} from "lucide-react";
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { useSystem, memoryUse } from "@/hooks/useSystem";
import type { SystemInfo } from "@/hooks/useSystem";
import { formatBytes, percent, splitDuration } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";

/** A usage bar that turns amber above 70% and red above 90%. */
function Bar({ value, className = "" }: { value: number; className?: string }) {
  const color = value > 90 ? "bg-red-500" : value > 70 ? "bg-amber-500" : "bg-primary";
  return (
    <div className={`h-2 w-full overflow-hidden rounded-full bg-muted ${className}`} role="progressbar"
      aria-valuenow={Math.round(value)} aria-valuemin={0} aria-valuemax={100}>
      <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${value}%` }} />
    </div>
  );
}

/** Label / value rows. */
function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(0,auto)_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="max-w-[8rem] text-muted-foreground sm:max-w-none">{label}</dt>
          <dd className="min-w-0 break-words text-right font-medium sm:text-left">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Section({ title, icon: Icon, description, children }: {
  title: string; icon: typeof Cpu; description?: string; children: ReactNode;
}) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <Icon className="h-4 w-4 text-muted-foreground" />
          {title}
        </CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

export function SystemTab() {
  const { t, i18n } = useTranslation();
  const { data, isLoading, isError } = useSystem();

  const duration = (secs: number) => {
    const { d, h, m } = splitDuration(secs);
    return d > 0 ? t('system.durationDays', { d, h, m }) : t('system.durationHours', { h, m });
  };
  const date = (unix: number) => new Date(unix * 1000).toLocaleString(i18n.resolvedLanguage);

  if (isLoading || !data) {
    return (
      <Card>
        <CardContent className="flex h-48 items-center justify-center gap-2 text-muted-foreground">
          {isError ? t('system.loadError') : <><Loader2 className="h-5 w-5 animate-spin" />{t('system.waiting')}</>}
        </CardContent>
      </Card>
    );
  }

  const { info, history } = data;
  const mem = memoryUse(info);
  const memPct = percent(mem.used, mem.total);
  const mainDisk = pickMainDisk(info);
  const diskPct = mainDisk ? percent(mainDisk.total - mainDisk.available, mainDisk.total) : 0;
  const chart = history.map(p => ({ ...p, label: new Date(p.time * 1000).toLocaleTimeString(i18n.resolvedLanguage) }));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <Stat title={t('system.cpu')} icon={Cpu} value={`${info.cpu.usage_percent.toFixed(1)}%`}
          note={t('system.cores', { count: info.cpu.logical_cores })} bar={info.cpu.usage_percent} />
        <Stat title={t('system.memory')} icon={MemoryStick} value={`${memPct.toFixed(0)}%`}
          note={`${formatBytes(mem.used)} / ${formatBytes(mem.total)}`} bar={memPct} />
        <Stat title={t('system.disk')} icon={HardDrive} value={mainDisk ? `${diskPct.toFixed(0)}%` : "-"}
          note={mainDisk ? t('system.freeOf', { free: formatBytes(mainDisk.available), total: formatBytes(mainDisk.total) }) : ""}
          bar={mainDisk ? diskPct : undefined} />
        <Stat title={t('system.uptime')} icon={Clock} value={duration(info.os.uptime_secs)}
          note={info.process ? t('system.appUptime', { time: duration(info.process.uptime_secs) }) : ""} />
      </div>

      <Section title={t('system.usageChart')} icon={Cpu} description={t('system.usageChartDesc')}>
        <div className="h-[220px] w-full sm:h-[260px]">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={chart} margin={{ left: -20, right: 8, top: 8 }}>
              <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
              <XAxis dataKey="label" tick={{ fontSize: 11 }} minTickGap={40} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} unit="%" />
              <Tooltip formatter={(v) => `${v}%`} contentStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="cpu" name={t('system.cpu')} stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.15} isAnimationActive={false} />
              <Area type="monotone" dataKey="memory" name={t('system.memory')} stroke="#10b981" fill="#10b981" fillOpacity={0.15} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title={t('system.os')} icon={Server}>
          <Facts rows={[
            [t('system.osName'), info.os.name || "-"],
            [t('system.kernel'), info.os.kernel || "-"],
            [t('system.hostname'), info.os.hostname || "-"],
            [t('system.arch'), info.os.arch],
            [t('system.container'), info.os.container ? <Badge variant="secondary">{info.os.container}</Badge> : t('common.no')],
            [t('system.bootTime'), info.os.boot_time ? date(info.os.boot_time) : "-"],
          ]} />
        </Section>

        <Section title={t('system.cpu')} icon={Cpu}>
          <Facts rows={[
            [t('system.model'), info.cpu.brand || "-"],
            [t('system.coreCount'), info.cpu.physical_cores
              ? t('system.coreDetail', { logical: info.cpu.logical_cores, physical: info.cpu.physical_cores })
              : String(info.cpu.logical_cores)],
            [t('system.frequency'), info.cpu.frequency_mhz ? `${info.cpu.frequency_mhz} MHz` : "-"],
            [t('system.loadAverage'), info.cpu.load_average.map(v => v.toFixed(2)).join(" / ")],
          ]} />
          <div className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
            {info.cpu.per_core_percent.map((v, i) => (
              <div key={i} className="min-w-0">
                <div className="flex justify-between text-xs text-muted-foreground">
                  <span>#{i}</span><span>{v.toFixed(0)}%</span>
                </div>
                <Bar value={v} className="h-1.5" />
              </div>
            ))}
          </div>
        </Section>

        <Section title={t('system.memory')} icon={MemoryStick}>
          <div className="space-y-4 text-sm">
            <Usage label={t('system.ram')} used={info.memory.used} total={info.memory.total} />
            {info.memory.limit && (
              <Usage label={t('system.containerLimit')} used={info.memory.limit_used ?? 0} total={info.memory.limit} />
            )}
            {info.memory.swap_total > 0
              ? <Usage label={t('system.swap')} used={info.memory.swap_used} total={info.memory.swap_total} />
              : <p className="text-muted-foreground">{t('system.noSwap')}</p>}
          </div>
        </Section>

        {info.process && (
          <Section title={t('system.app')} icon={Settings2}>
            <Facts rows={[
              [t('system.version'), `v${info.process.version}`],
              [t('system.pid'), String(info.process.pid)],
              [t('system.started'), date(info.process.started_at)],
              [t('system.appMemory'), formatBytes(info.process.memory)],
              [t('system.appCpu'), `${info.process.cpu_percent.toFixed(1)}%`],
              [t('system.threads'), info.process.threads?.toString() ?? "-"],
              [t('system.openFiles'), info.process.open_files === null ? "-"
                : info.process.open_files_limit ? `${info.process.open_files} / ${info.process.open_files_limit}` : String(info.process.open_files)],
            ]} />
          </Section>
        )}
      </div>

      <Section title={t('system.disks')} icon={HardDrive}>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('system.mount')}</TableHead>
              <TableHead>{t('system.fileSystem')}</TableHead>
              <TableHead className="w-[40%]">{t('system.used')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {info.disks.map(d => {
              const used = d.total - d.available;
              return (
                <TableRow key={d.mount_point}>
                  <TableCell className="font-mono text-sm">
                    <span className="inline-flex flex-wrap items-center justify-end gap-x-2 gap-y-1 sm:justify-start">
                      <span className="break-all">{d.mount_point}</span>
                      {d.read_only && <Badge variant="outline" className="whitespace-nowrap font-sans">{t('system.readOnly')}</Badge>}
                    </span>
                  </TableCell>
                  <TableCell className="text-sm">{d.file_system}</TableCell>
                  <TableCell>
                    <div className="flex flex-col gap-1">
                      <span className="text-xs text-muted-foreground">{formatBytes(used)} / {formatBytes(d.total)} ({percent(used, d.total).toFixed(0)}%)</span>
                      <Bar value={percent(used, d.total)} />
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
            {info.disks.length === 0 && (
              <TableRow><TableCell colSpan={3} className="h-16 text-center text-muted-foreground">-</TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </Section>

      <Section title={t('system.network')} icon={Network}>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('system.interface')}</TableHead>
              <TableHead>{t('system.addresses')}</TableHead>
              <TableHead>{t('system.traffic')}</TableHead>
              <TableHead>{t('system.total')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {info.networks.map(n => (
              <TableRow key={n.name}>
                <TableCell className="font-mono text-sm">{n.name}</TableCell>
                <TableCell>
                  <div className="flex flex-col font-mono text-xs">
                    {n.addresses.length ? n.addresses.map(a => <span key={a} className="break-all">{a}</span>) : "-"}
                  </div>
                </TableCell>
                <TableCell className="whitespace-nowrap text-sm">↓ {formatBytes(n.received_rate)}/s · ↑ {formatBytes(n.transmitted_rate)}/s</TableCell>
                <TableCell className="whitespace-nowrap text-sm text-muted-foreground">↓ {formatBytes(n.received_total)} · ↑ {formatBytes(n.transmitted_total)}</TableCell>
              </TableRow>
            ))}
            {info.networks.length === 0 && (
              <TableRow><TableCell colSpan={4} className="h-16 text-center text-muted-foreground">-</TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title={t('system.config')} icon={Settings2} description={t('system.configDesc')}>
          <Facts rows={[
            [t('system.dashboardPort'), `${info.ports.dashboard}/tcp`],
            [t('system.proxyPorts'), `HTTP ${info.ports.http} · HTTPS ${info.ports.https}`],
            [t('system.forwardPorts'), info.ports.forwards.length
              ? <span className="flex flex-wrap justify-end gap-1 sm:justify-start">{info.ports.forwards.map(p => <Badge key={p} variant="outline" className="px-1.5 font-mono">{p}</Badge>)}</span>
              : t('system.none')],
            [t('system.logLevel'), <code className="text-xs">{info.settings.log_level}</code>],
            [t('system.trustedProxies'), String(info.settings.trusted_proxies)],
            [t('system.blockedIps'), String(info.settings.blocked_ips)],
            [t('system.acmeEmail'), info.settings.acme_email ?? t('system.notSet')],
            [t('system.jwtSecret'), info.settings.jwt_secret_set
              ? t('system.jwtSet')
              : <span className="text-amber-600 dark:text-amber-400">{t('system.jwtDefault')}</span>],
            [t('system.bodyThrottle'), info.settings.upstream_body_throttle_ms ? `${info.settings.upstream_body_throttle_ms} ms` : t('system.notSet')],
          ]} />
        </Section>

        <Section title={t('system.data')} icon={Database}>
          <Facts rows={[
            [t('system.dataDir'), <code className="break-all text-xs">{info.storage.data_dir}</code>],
            [t('system.database'), formatBytes(info.storage.database_bytes)],
            [t('system.certFiles'), formatBytes(info.storage.certificates_bytes)],
            [t('system.logFiles'), formatBytes(info.storage.logs_bytes)],
            [t('tabs.hosts'), String(info.counts.hosts)],
            [t('forward.redirect'), String(info.counts.redirects)],
            [t('forward.port'), String(info.counts.streams)],
            [t('forward.dns'), String(info.counts.dns_forwards)],
            [t('tabs.accessLists'), String(info.counts.access_lists)],
            [t('tabs.users'), String(info.counts.users)],
            [t('tabs.certificates'), String(info.counts.certificates)],
            [t('system.updated'), date(info.collected_at)],
          ]} />
        </Section>
      </div>
    </div>
  );
}

function Stat({ title, icon: Icon, value, note, bar }: {
  title: string; icon: typeof Cpu; value: string; note: string; bar?: number;
}) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-2 space-y-0 pb-2">
        <CardTitle className="text-xs font-medium leading-snug sm:text-sm">{title}</CardTitle>
        <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
      </CardHeader>
      <CardContent>
        <div className="truncate text-xl font-bold sm:text-2xl">{value}</div>
        {bar !== undefined && <Bar value={bar} className="mt-2" />}
        <p className="mt-1 truncate text-xs text-muted-foreground">{note}</p>
      </CardContent>
    </Card>
  );
}

function Usage({ label, used, total }: { label: string; used: number; total: number }) {
  const value = percent(used, total);
  return (
    <div className="space-y-1">
      <div className="flex justify-between gap-2">
        <span>{label}</span>
        <span className="text-muted-foreground">{formatBytes(used)} / {formatBytes(total)} ({value.toFixed(0)}%)</span>
      </div>
      <Bar value={value} />
    </div>
  );
}

/** The disk holding the data directory, or the root disk. */
function pickMainDisk(info: SystemInfo) {
  const byLength = [...info.disks].sort((a, b) => b.mount_point.length - a.mount_point.length);
  return (
    byLength.find(d => info.storage.data_dir === d.mount_point || info.storage.data_dir.startsWith(d.mount_point.endsWith("/") ? d.mount_point : `${d.mount_point}/`))
    ?? info.disks.find(d => d.mount_point === "/")
    ?? info.disks[0]
  );
}
